--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later

pragma SPARK_Mode (Off);   --  trusted I/O shell over the proven codec core

with Ada.Command_Line;        use Ada.Command_Line;
with Ada.Text_IO;             use Ada.Text_IO;
with Ada.Directories;
with Ada.Streams;             use Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Strings.Unbounded;   use Ada.Strings.Unbounded;
with Ada.Unchecked_Conversion;
with GNAT.Sockets;           use GNAT.Sockets;
with GNAT.OS_Lib;

with Wire_Types;             use Wire_Types;
with Wal_Stream;
with Wal_Segment;
with Wal_Sealed;
with Secure;
with Wt_Key;
with Relay;
with Diode_Wire;
with Wt_Dpdk;

--  STREAMING-mode receiver daemon:
--
--    wt_stream_recv <port> <staging_dir> <archive_dir> [--key HEX64]
--
--  It captures Reed-Solomon fragments, hands each to Relay.Offer (which
--  regroups by stream+seq, erasure-decodes at K, dedups and anti-replays), and
--  on a recovered message opens the AEAD chunk, parses the Wal_Stream header
--  (which proves the segment name is safe and the offset is page-aligned and in
--  range), and pwrites the 8 KiB page at that offset into a staging file.  A
--  per-segment 2048-bit bitmap (Wal_Segment) tracks arrival; the segment is
--  finalized -- renamed into the archive -- only when EVERY page has arrived
--  (the proven Is_Complete), so a segment with a hole is never published.
procedure Wt_Stream_Recv is

   package SIO renames Ada.Streams.Stream_IO;

   Page_Size : constant := Wal_Stream.Page_Size;

   subtype Wire_SEA is Stream_Element_Array (1 .. Diode_Wire.Max_Packet);
   function To_Pkt is
     new Ada.Unchecked_Conversion (Wire_SEA, Diode_Wire.Packet);

   procedure Die (Msg : String) is
   begin
      Put_Line (Standard_Error, "[wt_stream_recv] " & Msg);
      GNAT.OS_Lib.OS_Exit (1);
   end Die;

   ---------------------------------------------------------------------------
   --  CLI
   ---------------------------------------------------------------------------
   Port     : Port_Type := 0;
   Stage_Dir : Unbounded_String := Null_Unbounded_String;
   Arch_Dir  : Unbounded_String := Null_Unbounded_String;
   Use_Key  : Boolean := False;
   Key      : Secure.Key_Bytes := (others => 0);
   Use_Dpdk : Boolean := False;
   Eal_Args : Unbounded_String := Null_Unbounded_String;

   procedure Parse_Cli is
      Pos : Natural := 0;
      I   : Natural := 1;
   begin
      while I <= Argument_Count loop
         declare
            A : constant String := Argument (I);
         begin
            if A = "--key" and then I < Argument_Count then
               I := I + 1;
               declare
                  Ok : Boolean;
               begin
                  Wt_Key.Parse_Hex (Argument (I), Key, Ok);
                  if not Ok then Die ("--key needs 64 hex chars"); end if;
                  Use_Key := True;
               end;
            elsif A = "--with-dpdk" then
               Use_Dpdk := True;
            elsif A = "--eal" and then I < Argument_Count then
               I := I + 1; Eal_Args := To_Unbounded_String (Argument (I));
            elsif A'Length >= 2 and then A (A'First .. A'First + 1) = "--" then
               Die ("unknown option " & A);
            else
               Pos := Pos + 1;
               case Pos is
                  when 1 => Port      := Port_Type'Value (A);
                  when 2 => Stage_Dir := To_Unbounded_String (A);
                  when 3 => Arch_Dir  := To_Unbounded_String (A);
                  when others => Die ("too many arguments");
               end case;
            end if;
         end;
         I := I + 1;
      end loop;
      if Pos < 3 then
         Die ("usage: wt_stream_recv <port> <staging_dir> <archive_dir> "
              & "[--key HEX64]");
      end if;
   end Parse_Cli;

   ---------------------------------------------------------------------------
   --  Reassembly state: one open staging file per Wal_Segment slot.
   ---------------------------------------------------------------------------
   T     : Wal_Segment.Table;
   Coll  : Relay.Collector;
   Files : array (Wal_Segment.Slot_Range) of SIO.File_Type;
   Open  : array (Wal_Segment.Slot_Range) of Boolean := (others => False);
   Names : array (Wal_Segment.Slot_Range) of Unbounded_String :=
     (others => Null_Unbounded_String);
   Cur_Session : U32 := 0;
   Have_Sess   : Boolean := False;

   function Name_Of (N : Wal_Stream.Seg_Name; L : Natural) return String is
      S : String (1 .. L);
   begin
      for I in 1 .. L loop
         S (I) := Character'Val (Natural (N (I)));
      end loop;
      return S;
   end Name_Of;

   procedure Discard_Slot (Slot : Wal_Segment.Slot_Range) is
   begin
      if Open (Slot) then
         SIO.Close (Files (Slot));
         if Ada.Directories.Exists
              (To_String (Stage_Dir) & "/" & To_String (Names (Slot)) & ".partial")
         then
            Ada.Directories.Delete_File
              (To_String (Stage_Dir) & "/" & To_String (Names (Slot)) & ".partial");
         end if;
         Open (Slot) := False;
      end if;
   end Discard_Slot;

   procedure Finalize (Slot : Wal_Segment.Slot_Range) is
      Nm    : constant String := To_String (Names (Slot));
      Part  : constant String := To_String (Stage_Dir) & "/" & Nm & ".partial";
      Final : constant String := To_String (Arch_Dir) & "/" & Nm;
   begin
      if Open (Slot) then
         SIO.Close (Files (Slot));
         Open (Slot) := False;
         Ada.Directories.Rename (Part, Final);
         Put_Line (Standard_Error,
           "[wt_stream_recv] finalized " & Nm & " -> " & Final);
      end if;
      Wal_Segment.Release (T, Slot);
   end Finalize;

   ---------------------------------------------------------------------------
   --  A page has been recovered: write it and tick the bitmap.
   ---------------------------------------------------------------------------
   procedure On_Page
     (Info : Wal_Stream.Info; Page : Stream_Element_Array)
   is
      Slot     : Wal_Segment.Slot_Range;
      Evicted  : Boolean;
      Is_New   : Boolean;
      Complete : Boolean;
      Nm       : constant String := Name_Of (Info.Name, Info.Name_Len);
   begin
      Wal_Segment.Acquire (T, Info.Name, Info.Name_Len, Slot, Evicted);
      if Evicted then Discard_Slot (Slot); end if;

      if not Open (Slot) then
         declare
            Part : constant String :=
              To_String (Stage_Dir) & "/" & Nm & ".partial";
         begin
            SIO.Create (Files (Slot), SIO.Out_File, Part);
            Names (Slot) := To_Unbounded_String (Nm);
            Open (Slot) := True;
         end;
      end if;

      --  pwrite: position at the page's byte offset, write 8 KiB.  Gaps between
      --  pages are sparse (zero-filled); a finalized segment has no gaps because
      --  Is_Complete requires every page.
      SIO.Set_Index (Files (Slot), SIO.Positive_Count (Info.Offset + 1));
      SIO.Write (Files (Slot), Page);

      Wal_Segment.Mark (T, Slot, Wal_Stream.Page_Of (Info.Offset),
                        Is_New, Complete);
      if Complete then
         Finalize (Slot);
      end if;
   end On_Page;

   ---------------------------------------------------------------------------
   --  A SEGMENT_COMPLETE marker: finalize what we hold for that segment.
   ---------------------------------------------------------------------------
   procedure On_Marker (Info : Wal_Stream.Info) is
      Slot : constant Wal_Segment.Slot_Or_None :=
        Wal_Segment.Find (T, Info.Name, Info.Name_Len);
   begin
      if Slot /= 0 then
         Finalize (Slot);
      end if;
   end On_Marker;

   ---------------------------------------------------------------------------
   --  Decode one recovered message (sealed page or control marker).
   ---------------------------------------------------------------------------
   procedure Consume (Msg : Relay.Msg_Bytes; Msg_Len : Relay.Msg_Byte_Count) is
      Plain : Secure.Plain_Buffer := (others => 0);
      PL    : Natural := 0;
      Ok    : Boolean := True;
   begin
      if Use_Key then
         declare
            Blob : Secure.Blob_Buffer := (others => 0);
            FSeq : U32;
            CPL  : Wal_Sealed.Chunk_Len_T;
         begin
            if Msg_Len > Secure.Max_Blob then return; end if;
            for I in 1 .. Msg_Len loop Blob (I) := Msg (I); end loop;
            Wal_Sealed.Open_Chunk (Blob, Wal_Sealed.Blob_Len_T (Msg_Len), Key, 0,
                                   Plain, CPL, FSeq, Ok);
            if not Ok then return; end if;
            PL := CPL;
         end;
      else
         if Msg_Len > Secure.Max_Plain then return; end if;
         for I in 1 .. Msg_Len loop Plain (I) := Msg (I); end loop;
         PL := Msg_Len;
      end if;

      if PL < Wal_Stream.Hdr_Size then return; end if;

      declare
         HB    : Wal_Stream.Hdr_Bytes;
         Info  : Wal_Stream.Info;
         Valid : Boolean;
      begin
         for I in HB'Range loop HB (I) := Plain (I + 1); end loop;
         Wal_Stream.Parse (HB, Info, Valid);
         if not Valid then return; end if;

         --  Sender restart -> discard everything half-built (offsets from the
         --  new life are not the same bytes as the old).
         declare
            Changed : Boolean;
         begin
            if not Have_Sess then
               Have_Sess := True; Cur_Session := Info.Session_Id;
            elsif Info.Session_Id /= Cur_Session then
               for S in Wal_Segment.Slot_Range loop Discard_Slot (S); end loop;
               Cur_Session := Info.Session_Id;
            end if;
            Wal_Segment.Note_Session (T, Info.Session_Id, Changed);
         end;

         case Info.Kind is
            when Wal_Stream.Data =>
               if PL >= Wal_Stream.Hdr_Size + Page_Size then
                  declare
                     Pg : Stream_Element_Array (1 .. Page_Size);
                  begin
                     for I in 1 .. Page_Size loop
                        Pg (Stream_Element_Offset (I)) :=
                          Stream_Element (Plain (Wal_Stream.Hdr_Size + I));
                     end loop;
                     On_Page (Info, Pg);
                  end;
               end if;
            when Wal_Stream.Segment_Complete =>
               On_Marker (Info);
         end case;
      end;
   end Consume;

   ---------------------------------------------------------------------------
   --  Socket + capture loop.
   ---------------------------------------------------------------------------
   Sock : Socket_Type;

   procedure Open_Socket is
      Addr : Sock_Addr_Type;
   begin
      Create_Socket (Sock, Family_Inet, Socket_Datagram);
      Set_Socket_Option (Sock, Socket_Level, (Reuse_Address, True));
      Set_Socket_Option (Sock, Socket_Level, (Receive_Buffer, 16#0080_0000#));
      Addr.Addr := Any_Inet_Addr;
      Addr.Port := Port;
      Bind_Socket (Sock, Addr);
   end Open_Socket;

   procedure Setup_Transport is
      Ok2 : Boolean;
   begin
      if Use_Dpdk then
         if not Wt_Dpdk.Available then
            Die ("built without DPDK support; rebuild WITH_DPDK=yes");
         end if;
         Wt_Dpdk.Init (To_String (Eal_Args), Ok2);
         if not Ok2 then Die ("DPDK init failed (EAL args? ethdev port?)"); end if;
      else
         Open_Socket;
      end if;
   end Setup_Transport;

   --  One candidate packet -> the relay -> (on a recovered message) the shell.
   procedure Handle (Pkt : Diode_Wire.Packet; Len : Diode_Wire.Pkt_Length) is
      Produced : Boolean;
      Out_Msg  : Relay.Msg_Bytes;
      Out_Len  : Relay.Msg_Byte_Count;
   begin
      Relay.Offer (Coll, Pkt, Len, Produced, Out_Msg, Out_Len);
      if Produced then
         Consume (Out_Msg, Out_Len);
      end if;
   end Handle;

begin
   Parse_Cli;
   Wal_Segment.Init (T);
   Relay.Init (Coll);
   Setup_Transport;
   Put_Line (Standard_Error,
     "[wt_stream_recv] receiving " & (if Use_Dpdk then "via DPDK (EtherType 0x88B9)"
       else "on UDP port" & Port'Image) & " -> " & To_String (Arch_Dir)
     & (if Use_Key then " (encrypted)" else " (cleartext)"));

   loop
      if Use_Dpdk then
         declare
            Bufs : Wt_Dpdk.Frame_Array;
            Lens : Wt_Dpdk.Length_Array;
            Cnt  : Natural;
         begin
            Wt_Dpdk.Rx_Burst (Bufs, Lens, Cnt);
            for I in 1 .. Cnt loop
               if Lens (I) >= Diode_Wire.Header_Len
                 and then Lens (I) <= Diode_Wire.Max_Packet
               then
                  declare
                     Pkt : Diode_Wire.Packet := (others => 0);
                  begin
                     for J in 0 .. Lens (I) - 1 loop Pkt (J) := Bufs (I) (J); end loop;
                     Handle (Pkt, Diode_Wire.Pkt_Length (Lens (I)));
                  end;
               end if;
            end loop;
            if Cnt = 0 then delay 0.000_1; end if;   --  yield when idle
         end;
      else
         declare
            SEA  : Wire_SEA;
            Last : Stream_Element_Offset;
            From : Sock_Addr_Type;
         begin
            Receive_Socket (Sock, SEA, Last, From);
            if Last >= Stream_Element_Offset (Diode_Wire.Header_Len) then
               Handle (To_Pkt (SEA), Diode_Wire.Pkt_Length (Last));
            end if;
         exception
            when Socket_Error => null;
         end;
      end if;
   end loop;
end Wt_Stream_Recv;
