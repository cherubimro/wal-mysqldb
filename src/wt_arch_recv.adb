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
with Ada.Unchecked_Deallocation;
with Interfaces;              use Interfaces;
with GNAT.Sockets;           use GNAT.Sockets;
with GNAT.OS_Lib;

with Wire_Types;
with Wal_Envelope;
with Wal_Sealed;
with Secure;
with Wt_Key;

with Lt_Types;
with Lt_Rng;
with Lt_Sample;
with Lt_Wire;
with Lt_Decoder_Std;

--  ARCHIVE-mode receiver daemon:
--
--    wt_arch_recv <port> <archive_dir> <seed> [--key HEX64]
--
--  It captures the LT fountain on <port>, decodes each group, reassembles the
--  sealed byte stream, opens each AEAD chunk (Wal_Sealed, which rejects a wrong
--  key, a tamper, OR an authentic chunk spliced to the wrong position), parses
--  the Wal_Envelope header (which proves the filename is a safe path component),
--  and writes the recovered segment to <archive_dir>/<name> via temp+rename.
--  <seed> and the key are shared out of band and must match the sender.
--
--  One transfer at a time (archive_command ships segments one by one); a new
--  file id resets the in-flight state.
procedure Wt_Arch_Recv is

   package WT  renames Wire_Types;
   package SIO renames Ada.Streams.Stream_IO;

   K        : constant := Lt_Types.K;
   Data_Len : constant := Lt_Types.Data_Len;
   Stride   : constant := K * Data_Len;

   Max_Groups : constant := 4;   --  covers a 16 MiB segment (~2 groups) + slack

   subtype U32 is Interfaces.Unsigned_32;
   subtype U64 is Interfaces.Unsigned_64;

   package Dec renames Lt_Decoder_Std;

   type Byte_Buf is array (Natural range <>) of WT.U8;
   type Byte_Ptr is access Byte_Buf;
   procedure Free is new Ada.Unchecked_Deallocation (Byte_Buf, Byte_Ptr);

   type State_Ptr is access Dec.State;

   --  A decoded group is K x 1356 B ~ 10 MiB -- far too big for the stack.
   type Group_Ptr is access Lt_Types.Symbol_Array;
   Decoded : Group_Ptr := null;   --  allocated on first use, reused

   subtype Wire_SEA is Stream_Element_Array (1 .. Lt_Wire.Max_Buf_Len);
   function To_Pkt is
     new Ada.Unchecked_Conversion (Wire_SEA, Lt_Wire.Packet_Buffer);

   procedure Die (Msg : String) is
   begin
      Put_Line (Standard_Error, "[wt_arch_recv] " & Msg);
      GNAT.OS_Lib.OS_Exit (1);
   end Die;

   ---------------------------------------------------------------------------
   --  CLI
   ---------------------------------------------------------------------------
   Port     : Port_Type := 0;
   Arch_Dir : Unbounded_String := Null_Unbounded_String;
   Seed     : U64 := 0;
   Use_Key  : Boolean := False;
   Key      : Secure.Key_Bytes := (others => 0);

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
               declare Ok : Boolean; begin
                  Wt_Key.Parse_Hex (Argument (I), Key, Ok);
                  if not Ok then Die ("--key needs 64 hex chars"); end if;
                  Use_Key := True;
               end;
            elsif A'Length >= 2 and then A (A'First .. A'First + 1) = "--" then
               Die ("unknown option " & A);
            else
               Pos := Pos + 1;
               case Pos is
                  when 1 => Port     := Port_Type'Value (A);
                  when 2 => Arch_Dir := To_Unbounded_String (A);
                  when 3 => Seed     := U64'Value (A);
                  when others => Die ("too many arguments");
               end case;
            end if;
         end;
         I := I + 1;
      end loop;
      if Pos < 3 then
         Die ("usage: wt_arch_recv <port> <archive_dir> <seed> [--key HEX64]");
      end if;
   end Parse_Cli;

   ---------------------------------------------------------------------------
   --  In-flight transfer state (one at a time).
   ---------------------------------------------------------------------------
   Cur_Name  : Unbounded_String := Null_Unbounded_String;
   SL        : Natural := 0;             --  sealed-stream length (from packets)
   Have_SL   : Boolean := False;
   N_Groups  : Natural := 0;             --  from EOT trailer (0 = unknown yet)
   Grp_State : array (0 .. Max_Groups - 1) of State_Ptr := (others => null);
   Grp_Done  : array (0 .. Max_Groups - 1) of Boolean := (others => False);
   Stream    : Byte_Ptr := null;         --  reassembled sealed stream

   procedure Reset_Transfer is
   begin
      Cur_Name := Null_Unbounded_String;
      SL := 0; Have_SL := False; N_Groups := 0;
      for G in Grp_State'Range loop
         if Grp_State (G) /= null then Grp_Done (G) := False; end if;
      end loop;
      if Stream /= null then Free (Stream); end if;
   end Reset_Transfer;

   ---------------------------------------------------------------------------
   --  Write the recovered plaintext to <archive_dir>/<name> (temp + rename).
   ---------------------------------------------------------------------------
   procedure Write_Out (Name : String; Payload : Byte_Buf) is
      Dir   : constant String := To_String (Arch_Dir);
      Final : constant String := Dir & "/" & Name;
      Tmp   : constant String := Final & ".partial";
      F     : SIO.File_Type;
      Blk   : Stream_Element_Array (1 .. 65536);   --  fixed: never on the heap
      BN    : Stream_Element_Offset := 0;
   begin
      SIO.Create (F, SIO.Out_File, Tmp);
      for I in Payload'Range loop
         BN := BN + 1;
         Blk (BN) := Stream_Element (Payload (I));
         if BN = Blk'Last then
            SIO.Write (F, Blk (1 .. BN)); BN := 0;
         end if;
      end loop;
      if BN > 0 then
         SIO.Write (F, Blk (1 .. BN));
      end if;
      SIO.Close (F);
      Ada.Directories.Rename (Tmp, Final);
   end Write_Out;

   ---------------------------------------------------------------------------
   --  All groups decoded -> unseal, parse, write.
   ---------------------------------------------------------------------------
   procedure Finish_Transfer is
      --  Plaintext buffer (envelope 256 + up to 16 MiB).
      Plain : Byte_Ptr :=
        new Byte_Buf (0 .. Wal_Envelope.Hdr_Size + Wal_Envelope.Max_Payload - 1);
      P_Len : Natural := 0;
      Ok    : Boolean := True;

      function Get32 (At_Off : Natural) return U32 is
        (Shift_Left (U32 (Stream (At_Off)), 24)
           or Shift_Left (U32 (Stream (At_Off + 1)), 16)
           or Shift_Left (U32 (Stream (At_Off + 2)), 8)
           or U32 (Stream (At_Off + 3)));
   begin
      if Use_Key then
         declare
            Pos      : Natural := 0;
            N_Chunks : Natural;
         begin
            if SL < 4 then Ok := False; end if;
            if Ok then
               N_Chunks := Natural (Get32 (0)); Pos := 4;
               for C in 0 .. N_Chunks - 1 loop
                  exit when not Ok;
                  if Pos + 4 > SL then Ok := False; exit; end if;
                  declare
                     BLen : constant Natural := Natural (Get32 (Pos));
                     Blob : Secure.Blob_Buffer := (others => 0);
                     PBuf : Secure.Plain_Buffer;
                     PL   : Secure.Plain_Len_T;
                     FSeq : WT.U32;
                     COk  : Boolean;
                  begin
                     Pos := Pos + 4;
                     if BLen > Secure.Max_Blob or else Pos + BLen > SL then
                        Ok := False; exit;
                     end if;
                     for I in 1 .. BLen loop
                        Blob (I) := Stream (Pos + I - 1);
                     end loop;
                     Pos := Pos + BLen;
                     Wal_Sealed.Open_Chunk
                       (Blob, BLen, Key, WT.U32 (C), PBuf, PL, FSeq, COk);
                     if not COk then Ok := False; exit; end if;
                     for I in 1 .. PL loop
                        Plain (P_Len) := PBuf (I);
                        P_Len := P_Len + 1;
                     end loop;
                  end;
               end loop;
            end if;
         end;
      else
         P_Len := SL;
         for I in 0 .. SL - 1 loop
            Plain (I) := Stream (I);
         end loop;
      end if;

      if not Ok or else P_Len < Wal_Envelope.Hdr_Size then
         Put_Line (Standard_Error, "[wt_arch_recv] drop: decrypt/frame failed");
         Free (Plain); Reset_Transfer; return;
      end if;

      --  Parse the envelope header (proves the name is a safe path component).
      declare
         HB : Wal_Envelope.Hdr_Bytes;
         H  : Wal_Envelope.Header;
         Valid : Boolean;
      begin
         for I in HB'Range loop HB (I) := Plain (I); end loop;
         Wal_Envelope.Parse (HB, H, Valid);
         if not Valid then
            Put_Line (Standard_Error, "[wt_arch_recv] drop: bad envelope");
            Free (Plain); Reset_Transfer; return;
         end if;
         if Wal_Envelope.Hdr_Size + H.Payload_Size > P_Len then
            Put_Line (Standard_Error, "[wt_arch_recv] drop: short payload");
            Free (Plain); Reset_Transfer; return;
         end if;

         declare
            Nm : String (1 .. H.Name_Len);
         begin
            for I in 1 .. H.Name_Len loop
               Nm (I) := Character'Val (Natural (H.Name (I)));
            end loop;
            Write_Out
              (Nm,
               Plain (Wal_Envelope.Hdr_Size
                      .. Wal_Envelope.Hdr_Size + H.Payload_Size - 1));
            Put_Line (Standard_Error,
              "[wt_arch_recv] wrote " & To_String (Arch_Dir) & "/" & Nm
              & " (" & H.Payload_Size'Image & " B)");
         end;
      end;
      Free (Plain);
      Reset_Transfer;
   end Finish_Transfer;

   ---------------------------------------------------------------------------
   --  Try to decode any group that has enough packets; store its bytes.
   ---------------------------------------------------------------------------
   procedure Try_Decode (G : Natural) is
      Success : Boolean;
   begin
      if Grp_Done (G) or else Grp_State (G) = null then return; end if;
      if Decoded = null then
         Decoded := new Lt_Types.Symbol_Array (0 .. K - 1);
      end if;
      Dec.Decode (Grp_State (G).all, Decoded.all, Success);
      if Success then
         if Stream = null then
            Stream := new Byte_Buf (0 .. SL - 1);
         end if;
         for S in 0 .. K - 1 loop
            for B in 0 .. Data_Len - 1 loop
               declare
                  Idx : constant Natural := G * Stride + S * Data_Len + B;
               begin
                  exit when Idx >= SL;
                  Stream (Idx) := Decoded.all (S) (B);
               end;
            end loop;
         end loop;
         Grp_Done (G) := True;
      end if;
   end Try_Decode;

   function All_Groups_Done return Boolean is
   begin
      if N_Groups = 0 or else not Have_SL then return False; end if;
      for G in 0 .. N_Groups - 1 loop
         if not Grp_Done (G) then return False; end if;
      end loop;
      return True;
   end All_Groups_Done;

   ---------------------------------------------------------------------------
   --  Socket + capture loop.
   ---------------------------------------------------------------------------
   Sock : Socket_Type;

   procedure Open_Socket is
      Addr : Sock_Addr_Type;
   begin
      Create_Socket (Sock, Family_Inet, Socket_Datagram);
      Set_Socket_Option (Sock, Socket_Level, (Reuse_Address, True));
      --  Single-threaded capture: buffer the fountain burst in the kernel so a
      --  slow decode iteration does not drop packets we still need.
      Set_Socket_Option (Sock, Socket_Level, (Receive_Buffer, 16#0080_0000#));
      Addr.Addr := Any_Inet_Addr;
      Addr.Port := Port;
      Bind_Socket (Sock, Addr);
   end Open_Socket;

   function Trim_Nul (S : String) return String is
      L : Natural := S'Last;
   begin
      while L >= S'First and then S (L) = ASCII.NUL loop
         L := L - 1;
      end loop;
      return S (S'First .. L);
   end Trim_Nul;

   ---------------------------------------------------------------------------
   --  Route one received packet into the in-flight transfer.
   ---------------------------------------------------------------------------
   procedure Handle (Pkt : Lt_Wire.Packet_Buffer) is
      F_Size : U64;
      Group  : U32;
      Part   : U32;
      Payl   : Lt_Types.Symbol;
      Name   : constant String := Trim_Nul (Lt_Wire.Name_Field (Pkt));
   begin
      Lt_Wire.Parse (Pkt, F_Size, Group, Part, Payl);

      --  A different file id means a new transfer: start fresh.
      if Cur_Name = Null_Unbounded_String then
         Cur_Name := To_Unbounded_String (Name);
      elsif To_String (Cur_Name) /= Name then
         Reset_Transfer;
         Cur_Name := To_Unbounded_String (Name);
      end if;

      if not Have_SL then
         SL := Natural (F_Size);
         Have_SL := True;
         for G in Grp_State'Range loop
            Dec.Reset (Grp_State (G).all);
            Grp_Done (G) := False;
         end loop;
      end if;

      if Part = Lt_Wire.Part_Eot then
         --  Trailer: all data is now in.  It carries the group count; decode
         --  each group ONCE here (Decode is O(K.edges) -- doing it per packet
         --  would starve the capture loop and drop the packets we still need).
         N_Groups := Natural (Group);
         for G in 0 .. N_Groups - 1 loop
            Try_Decode (G);
         end loop;
      else
         --  Data packet: just fold it in (fast); no decode yet.
         if Group < U32 (Max_Groups) and then not Grp_Done (Natural (Group)) then
            declare
               CSeed : constant U64 :=
                 Lt_Rng.Coding_Seed (Seed, U64 (Group), U64 (Part));
               Deg   : Lt_Types.Degree_Range;
               Ids   : Lt_Types.Id_Array (1 .. K);
               Ok    : Boolean;
            begin
               Lt_Sample.Sample_Indices (CSeed, Deg, Ids);
               Dec.Add_Packet (Grp_State (Natural (Group)).all,
                               Deg, Ids, Payl, Ok);
            end;
         end if;
      end if;

      if All_Groups_Done then
         Finish_Transfer;
      end if;
   end Handle;

begin
   Parse_Cli;
   for G in Grp_State'Range loop
      Grp_State (G) := new Dec.State;
   end loop;
   Open_Socket;
   Put_Line (Standard_Error,
     "[wt_arch_recv] listening on port" & Port'Image & " -> "
     & To_String (Arch_Dir) & (if Use_Key then " (encrypted)" else " (cleartext)"));

   loop
      declare
         SEA  : Wire_SEA;
         Last : Stream_Element_Offset;
         From : Sock_Addr_Type;
      begin
         Receive_Socket (Sock, SEA, Last, From);
         if Last = Wire_SEA'Last then
            Handle (To_Pkt (SEA));
         end if;
      exception
         when Socket_Error => null;
      end;
   end loop;
end Wt_Arch_Recv;
