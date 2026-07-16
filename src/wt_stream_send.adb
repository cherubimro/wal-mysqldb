--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later

pragma SPARK_Mode (Off);   --  trusted I/O shell over the proven codec core

with Ada.Command_Line;        use Ada.Command_Line;
with Ada.Text_IO;             use Ada.Text_IO;
with Ada.Directories;         use Ada.Directories;
with Ada.Streams;             use Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Strings.Unbounded;   use Ada.Strings.Unbounded;
with Ada.Unchecked_Conversion;
with GNAT.Sockets;           use GNAT.Sockets;
with GNAT.OS_Lib;

with Wire_Types;             use Wire_Types;
with Wal_Stream;
with Wal_Sealed;
with Secure;
with Wt_Key;
with Relay;
with Diode_Wire;
with Wt_Dpdk;

--  STREAMING-mode sender.  Ships individual 8 KiB binlog pages as Reed-Solomon
--  fragments over UDP -- the low-latency path (~100 ms lag vs a full segment):
--
--    wt_stream_send <target> <dst_ip> <port> [--key HEX64] [--parity M]
--                   [--pace-us N] [--follow | --binlog-dir] [--idle-ms N]
--
--  <target> is a single binlog file, or -- with --binlog-dir -- a binlog spool
--  directory: the daemon then tracks the current (highest-named) binlog file,
--  streams its pages as they are written, and on rotation sends a
--  SEGMENT_COMPLETE marker for the old segment and switches to the new one.
--
--  For each page it builds a Wal_Stream header (segment name + byte offset),
--  optionally seals [header||page] with ChaCha20-Poly1305 -- a UNIQUE nonce per
--  page (File_Seq = the monotonic page sequence, so no nonce is ever reused) --
--  and hands the result to Relay.Protect, which erasure-codes it into K data +
--  M parity MTU-sized diode packets.  A lost fragment is therefore recovered,
--  not fatal (the C original sent one 8 KiB+ datagram per page, so a single lost
--  IP fragment lost the whole page).
procedure Wt_Stream_Send is

   package SIO renames Ada.Streams.Stream_IO;

   Page_Size    : constant := Wal_Stream.Page_Size;   --  8192
   Wal_Name_Len : constant := Wal_Stream.Seg_Name_Len; --  24

   --  Interleaving depth cap.  With depth D, up to D pages are in flight at the
   --  receiver at once; Relay.Max_Inflight is exactly how many partial pages its
   --  Collector holds, so D must not exceed it.
   Max_Interleave : constant := Relay.Max_Inflight;   --  16

   type Byte_Buf is array (Natural range <>) of U8;

   subtype Wire_SEA is Stream_Element_Array (1 .. Diode_Wire.Max_Packet);
   function To_SEA is
     new Ada.Unchecked_Conversion (Diode_Wire.Packet, Wire_SEA);

   procedure Die (Msg : String) is
   begin
      Put_Line (Standard_Error, "[wt_stream_send] " & Msg);
      GNAT.OS_Lib.OS_Exit (1);
   end Die;

   function Basename (S : String) return String is
      Cut : Natural := S'First - 1;
   begin
      for I in S'Range loop
         if S (I) = '/' then Cut := I; end if;
      end loop;
      return S (Cut + 1 .. S'Last);
   end Basename;

   ---------------------------------------------------------------------------
   --  CLI
   ---------------------------------------------------------------------------
   Target   : Unbounded_String := Null_Unbounded_String;
   Dst_Ip   : Unbounded_String := Null_Unbounded_String;
   Port     : Port_Type := 0;
   Use_Key  : Boolean := False;
   Key      : Secure.Key_Bytes := (others => 0);
   Parity   : Natural := 3;
   Pace_Us  : Natural := 0;
   Interleave : Natural := 1;   --  1 = send each page's fragments back-to-back
   Follow   : Boolean := False;
   Bl_Dir   : Boolean := False;   --  --binlog-dir daemon mode
   Idle_Ms  : Natural := 2000;
   Use_Dpdk : Boolean := False;
   Eal_Args : Unbounded_String := Null_Unbounded_String;
   Dst_Mac  : Unbounded_String := Null_Unbounded_String;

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
            elsif A = "--parity" and then I < Argument_Count then
               I := I + 1; Parity := Natural'Value (Argument (I));
            elsif A = "--interleave" and then I < Argument_Count then
               I := I + 1; Interleave := Natural'Value (Argument (I));
            elsif A = "--pace-us" and then I < Argument_Count then
               I := I + 1; Pace_Us := Natural'Value (Argument (I));
            elsif A = "--idle-ms" and then I < Argument_Count then
               I := I + 1; Idle_Ms := Natural'Value (Argument (I));
            elsif A = "--follow" then
               Follow := True;
            elsif A = "--binlog-dir" then
               Bl_Dir := True;
            elsif A = "--with-dpdk" then
               Use_Dpdk := True;
            elsif A = "--eal" and then I < Argument_Count then
               I := I + 1; Eal_Args := To_Unbounded_String (Argument (I));
            elsif A = "--dst" and then I < Argument_Count then
               I := I + 1; Dst_Mac := To_Unbounded_String (Argument (I));
            elsif A'Length >= 2 and then A (A'First .. A'First + 1) = "--" then
               Die ("unknown option " & A);
            else
               Pos := Pos + 1;
               case Pos is
                  when 1 => Target := To_Unbounded_String (A);
                  when 2 => Dst_Ip := To_Unbounded_String (A);
                  when 3 => Port   := Port_Type'Value (A);
                  when others => Die ("too many arguments");
               end case;
            end if;
         end;
         I := I + 1;
      end loop;
      if Pos < 3 then
         Die ("usage: wt_stream_send <target> <ip> <port> "
              & "[--key HEX64] [--parity M] [--pace-us N] "
              & "[--follow | --binlog-dir] [--idle-ms N]");
      end if;
      if Parity > 40 then Die ("--parity too large"); end if;
      if Interleave < 1 then Interleave := 1; end if;
      if Interleave > Max_Interleave then Interleave := Max_Interleave; end if;
   end Parse_Cli;

   ---------------------------------------------------------------------------
   --  Socket
   ---------------------------------------------------------------------------
   Sock : Socket_Type;

   procedure Open_Socket is
      Addr : Sock_Addr_Type;
   begin
      Create_Socket (Sock, Family_Inet, Socket_Datagram);
      Addr.Addr := Addresses (Get_Host_By_Name (To_String (Dst_Ip)), 1);
      Addr.Port := Port;
      Connect_Socket (Sock, Addr);
   end Open_Socket;

   procedure Send_Pkt (P : Diode_Wire.Packet; Len : Diode_Wire.Pkt_Length) is
   begin
      if Use_Dpdk then
         declare
            Fr : Wt_Dpdk.Frame := (others => 0);
         begin
            for I in 0 .. Len - 1 loop Fr (I) := P (I); end loop;
            Wt_Dpdk.Tx (Fr, Len);
         end;
      else
         declare
            Data : constant Wire_SEA := To_SEA (P);
            Last : Stream_Element_Offset;
         begin
            Send_Socket (Sock, Data (1 .. Stream_Element_Offset (Len)), Last);
         end;
      end if;
      if Pace_Us > 0 then
         delay Duration (Pace_Us) / 1_000_000.0;
      end if;
   exception
      when Socket_Error => null;
   end Send_Pkt;

   ---------------------------------------------------------------------------
   --  Bring up whichever transport was selected.
   ---------------------------------------------------------------------------
   procedure Setup_Transport is
      Ok2 : Boolean;
   begin
      if Use_Dpdk then
         if not Wt_Dpdk.Available then
            Die ("built without DPDK support; rebuild WITH_DPDK=yes");
         end if;
         Wt_Dpdk.Init (To_String (Eal_Args), Ok2);
         if not Ok2 then Die ("DPDK init failed (EAL args? ethdev port?)"); end if;
         if Dst_Mac /= Null_Unbounded_String then
            Wt_Dpdk.Set_Dst (To_String (Dst_Mac), Ok2);
         end if;
         Wt_Dpdk.Wait_Link (5_000, Ok2);   --  best-effort; TX drops if down
      else
         Open_Socket;
      end if;
   end Setup_Transport;

   ---------------------------------------------------------------------------
   --  Session identity + AEAD salt (both fresh per run), monotonic page seq.
   ---------------------------------------------------------------------------
   Salt       : constant U32 := Wt_Key.Random_Salt;
   Session_Id : constant U32 := Wt_Key.Random_Salt;
   Stream_Id  : constant U64 :=
     Shift_Left (U64 (Salt), 32) or U64 (Session_Id);
   Page_Seq   : U32 := 0;   --  also the AEAD File_Seq (nonce unique per page)

   --  The segment currently being streamed.
   NB : Wal_Stream.Seg_Name := (others => 0);
   NL : Natural := 0;

   procedure Set_Segment (Name : String) is
   begin
      NB := (others => 0);
      NL := (if Name'Length <= Wal_Name_Len then Name'Length else Wal_Name_Len);
      for I in 1 .. NL loop
         NB (I) := U8 (Character'Pos (Name (Name'First + I - 1)));
      end loop;
      if not Wal_Stream.Safe_Seg (NB, NL) then
         Die ("segment name is not a safe path component: " & Name);
      end if;
   end Set_Segment;

   ---------------------------------------------------------------------------
   --  Fragment interleaving across pages.
   --
   --  Reed-Solomon protects each page against up to M lost fragments -- but the
   --  N = K+M fragments of one page, sent back-to-back, are all vulnerable to a
   --  single burst.  So we buffer the protected fragment sets of up to
   --  Interleave pages and emit them COLUMN-MAJOR: fragment 1 of every buffered
   --  page, then fragment 2 of every page, ...  A burst of B consecutive losses
   --  now hits at most ceil(B / Interleave) fragments of any single page, so a
   --  burst up to M * Interleave long is still recoverable.  The receiver needs
   --  no change: Relay.Offer regroups by (stream, page seq) whatever the order.
   ---------------------------------------------------------------------------
   type Job is record
      Pkts : Relay.Packet_Array;
      Lens : Relay.Length_Array;
      N    : Relay.Out_Count := 0;
   end record;
   type Job_Array is array (1 .. Max_Interleave) of Job;
   type Job_Ptr   is access Job_Array;
   Jobs  : constant Job_Ptr := new Job_Array;   --  ~2.7 MB, on the heap not stack
   NJobs : Natural := 0;

   procedure Flush is
      Max_N : Natural := 0;
   begin
      for J in 1 .. NJobs loop
         if Jobs (J).N > Max_N then Max_N := Jobs (J).N; end if;
      end loop;
      for Round in 1 .. Max_N loop
         for J in 1 .. NJobs loop
            if Round <= Jobs (J).N then
               Send_Pkt (Jobs (J).Pkts (Round), Jobs (J).Lens (Round));
            end if;
         end loop;
      end loop;
      NJobs := 0;
   end Flush;

   --  Protect one message into the interleave buffer; flush when it is full.
   procedure Emit (Msg : Relay.Msg_Bytes; Msg_Len : Relay.Msg_Byte_Count) is
      Ok : Boolean;
   begin
      NJobs := NJobs + 1;
      Relay.Protect (Msg, Msg_Len, Stream_Id, Page_Seq, Parity,
                     Jobs (NJobs).Pkts, Jobs (NJobs).Lens, Jobs (NJobs).N, Ok);
      if not Ok then NJobs := NJobs - 1; end if;   --  drop an unprotectable msg
      Page_Seq := Page_Seq + 1;
      if NJobs >= Interleave then Flush; end if;
   end Emit;

   procedure Emit_Framed (Hdr : Wal_Stream.Hdr_Bytes; Page : Byte_Buf) is
      Plain_Len : constant Natural := Wal_Stream.Hdr_Size + Page'Length;
      Msg  : Relay.Msg_Bytes := (others => 0);
   begin
      if Use_Key then
         declare
            CB   : Secure.Plain_Buffer := (others => 0);
            Blob : Secure.Blob_Buffer;
            BLen : Secure.Blob_Len_T;
         begin
            for I in Hdr'Range loop CB (I + 1) := Hdr (I); end loop;
            for I in Page'Range loop
               CB (Wal_Stream.Hdr_Size + I - Page'First + 1) := Page (I);
            end loop;
            Wal_Sealed.Seal_Chunk (CB, Plain_Len, Key, Salt, Page_Seq, 0,
                                   Blob, BLen);
            for I in 1 .. BLen loop Msg (I) := Blob (I); end loop;
            Emit (Msg, BLen);
         end;
      else
         for I in Hdr'Range loop Msg (I + 1) := Hdr (I); end loop;
         for I in Page'Range loop
            Msg (Wal_Stream.Hdr_Size + I - Page'First + 1) := Page (I);
         end loop;
         Emit (Msg, Plain_Len);
      end if;
   end Emit_Framed;

   --  Emit the full page at byte Off of the open file F (positioned absolutely).
   procedure Stream_Page (F : in out SIO.File_Type; Off : Natural) is
      Blk  : Stream_Element_Array (1 .. Page_Size);
      Last : Stream_Element_Offset;
      Page : Byte_Buf (0 .. Page_Size - 1) := (others => 0);
      Hdr  : Wal_Stream.Hdr_Bytes;
      Info : Wal_Stream.Info;
   begin
      SIO.Set_Index (F, SIO.Positive_Count (Off + 1));
      SIO.Read (F, Blk, Last);
      for I in Blk'First .. Last loop
         Page (Natural (I - Blk'First)) := U8 (Blk (I));
      end loop;
      Info := (Kind       => Wal_Stream.Data,
               Session_Id => Session_Id,
               Seq_No     => Page_Seq,
               Name       => NB,
               Name_Len   => NL,
               Offset     => Off);
      Wal_Stream.Encode (Info, Hdr);
      Emit_Framed (Hdr, Page);
   end Stream_Page;

   --  Emit a SEGMENT_COMPLETE marker for the current segment (NB/NL).
   procedure Send_Complete is
      Hdr   : Wal_Stream.Hdr_Bytes;
      Empty : Byte_Buf (1 .. 0);
      Info  : constant Wal_Stream.Info :=
        (Kind       => Wal_Stream.Segment_Complete,
         Session_Id => Session_Id,
         Seq_No     => Page_Seq,
         Name       => NB,
         Name_Len   => NL,
         Offset     => 0);
   begin
      Wal_Stream.Encode (Info, Hdr);
      Emit_Framed (Hdr, Empty);
      Flush;   --  push the marker (and any pages still buffered) out now
   end Send_Complete;

   ---------------------------------------------------------------------------
   --  binlog dir: the current binlog is the highest-named "prefix.NNNNNN" file
   --  (e.g. mariadb-bin.000042).  MySQL/MariaDB pad the numeric suffix to a
   --  fixed 6 digits within one log_bin prefix, so lexicographic order is
   --  chronological order -- the same "greatest name wins" as for WAL.
   ---------------------------------------------------------------------------
   function Is_Binlog_Name (S : String) return Boolean is
      Dot : Natural := 0;
   begin
      if S'Length > Wal_Name_Len then return False; end if;   --  fits the header
      for I in S'Range loop
         if S (I) = '.' then Dot := I; end if;
      end loop;
      --  need a dot, at least one char before it, and only digits after it.
      if Dot = 0 or else Dot = S'First or else Dot = S'Last then
         return False;
      end if;
      for I in Dot + 1 .. S'Last loop
         if S (I) not in '0' .. '9' then return False; end if;
      end loop;
      return True;
   end Is_Binlog_Name;

   function Find_Current (Dir : String) return String is
      Best : Unbounded_String := Null_Unbounded_String;
      Srch : Search_Type;
      Ent  : Directory_Entry_Type;
   begin
      Start_Search (Srch, Dir, "",
                    (Ordinary_File => True, others => False));
      while More_Entries (Srch) loop
         Get_Next_Entry (Srch, Ent);
         declare
            Nm : constant String := Simple_Name (Ent);
         begin
            if Is_Binlog_Name (Nm)
              and then (Best = Null_Unbounded_String
                        or else Nm > To_String (Best))
            then
               Best := To_Unbounded_String (Nm);
            end if;
         end;
      end loop;
      End_Search (Srch);
      return To_String (Best);
   end Find_Current;

begin
   Parse_Cli;
   Setup_Transport;

   if Bl_Dir then
      -----------------------------------------------------------------------
      --  Daemon: watch the binlog spool, follow the current file, rotate on change.
      -----------------------------------------------------------------------
      declare
         Dir     : constant String := To_String (Target);
         Cur     : Unbounded_String := Null_Unbounded_String;
         F       : SIO.File_Type;
         F_Open  : Boolean := False;
         Off     : Natural := 0;
      begin
         if not Exists (Dir) or else Kind (Dir) /= Directory then
            Die ("--binlog-dir target is not a directory: " & Dir);
         end if;
         Put_Line (Standard_Error,
           "[wt_stream_send] watching " & Dir & " -> "
           & To_String (Dst_Ip) & ":" & Port'Image
           & (if Use_Key then " (encrypted)" else " (cleartext)"));
         loop
            declare
               Now : constant String := Find_Current (Dir);
            begin
               if Now /= "" and then Now /= To_String (Cur) then
                  if F_Open then          --  rotation: finish the old segment
                     Send_Complete;
                     SIO.Close (F);
                     F_Open := False;
                  end if;
                  Cur := To_Unbounded_String (Now);
                  Set_Segment (Now);
                  Off := 0;
                  SIO.Open (F, SIO.In_File, Dir & "/" & Now);
                  F_Open := True;
                  Put_Line (Standard_Error, "[wt_stream_send] segment " & Now);
               end if;

               if F_Open then
                  declare
                     Size : constant Natural :=
                       Natural (Ada.Directories.Size (Dir & "/" & To_String (Cur)));
                  begin
                     while Off + Page_Size <= Size loop
                        Stream_Page (F, Off);
                        Off := Off + Page_Size;
                     end loop;
                  end;
               end if;
            end;
            if NJobs > 0 then Flush; end if;   --  don't let pages wait a poll
            delay 0.1;   --  ~100 ms poll = the stream lag
         end loop;
      end;

   else
      -----------------------------------------------------------------------
      --  Single-file mode: batch (default) or --follow a growing file.
      -----------------------------------------------------------------------
      declare
         Path : constant String := To_String (Target);
         F    : SIO.File_Type;
         Off  : Natural := 0;
         Npag : Natural := 0;
         Idle : Natural := 0;
      begin
         if not Exists (Path) then Die ("no such file: " & Path); end if;
         Set_Segment (Basename (Path));
         SIO.Open (F, SIO.In_File, Path);
         loop
            declare
               Size : constant Natural := Natural (Ada.Directories.Size (Path));
               Grew : Boolean := False;
            begin
               while Off + Page_Size <= Size loop
                  Stream_Page (F, Off); Off := Off + Page_Size;
                  Npag := Npag + 1; Grew := True;
               end loop;
               exit when not Follow;
               if Grew then Idle := 0;
               else
                  Idle := Idle + 100;
                  exit when Idle >= Idle_Ms;
               end if;
               if NJobs > 0 then Flush; end if;   --  don't let pages wait a poll
               delay 0.1;
            end;
         end loop;
         SIO.Close (F);
         Send_Complete;
         Put_Line (Standard_Error,
           "[wt_stream_send] " & Basename (Path) & ":" & Npag'Image
           & " page(s) streamed, parity" & Parity'Image
           & " interleave" & Interleave'Image
           & (if Use_Key then " (encrypted)" else " (cleartext)"));
      end;
   end if;
end Wt_Stream_Send;
