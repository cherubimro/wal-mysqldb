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
with Lt_Encoder;
with Lt_Wire;

--  ARCHIVE-mode sender.  Invoked (typically from a binlog-spool watcher)
--  once per finished 16 MiB binlog:
--
--    wt_arch_send <segment_file> <dst_ip> <port> <seed> [--key HEX64]
--                 [--overhead F] [--pace-us N]
--
--  It wraps the segment in a Wal_Envelope header (carrying its ORIGINAL name so
--  the far side can re-file it), optionally seals it with ChaCha20-Poly1305 in
--  64 KiB chunks (Wal_Sealed, position-bound nonces), and emits the resulting
--  byte stream as an LT fountain over UDP.  <seed> is shared out of band and
--  must match the receiver; a diode has no back-channel, so there is no ACK --
--  overhead F (default 1.6) sets how many coding packets per K to blast.
procedure Wt_Arch_Send is

   package SIO renames Ada.Streams.Stream_IO;
   package WT  renames Wire_Types;

   K        : constant := Lt_Types.K;            --  7375 symbols / group
   Data_Len : constant := Lt_Types.Data_Len;     --  1356 bytes / symbol
   Stride   : constant := K * Data_Len;          --  bytes per LT group

   Chunk_Plain : constant := Wal_Sealed.Chunk_Max;   --  65536
   Overhead_Sz : constant := Wal_Sealed.Overhead;    --  28

   subtype U32 is Interfaces.Unsigned_32;        --  the LT / local scalar type
   subtype U64 is Interfaces.Unsigned_64;

   type Byte_Buf is array (Natural range <>) of WT.U8;
   type Byte_Ptr is access Byte_Buf;
   procedure Free is new Ada.Unchecked_Deallocation (Byte_Buf, Byte_Ptr);

   type Group_Ptr is access Lt_Types.Symbol_Array;
   procedure Free is new Ada.Unchecked_Deallocation
     (Lt_Types.Symbol_Array, Group_Ptr);

   subtype Wire_SEA is Stream_Element_Array (1 .. Lt_Wire.Max_Buf_Len);
   function To_SEA is
     new Ada.Unchecked_Conversion (Lt_Wire.Packet_Buffer, Wire_SEA);

   procedure Die (Msg : String) is
   begin
      Put_Line (Standard_Error, "[wt_arch_send] " & Msg);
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
   Seg_Path : Unbounded_String := Null_Unbounded_String;
   Dst_Ip   : Unbounded_String := Null_Unbounded_String;
   Port     : Port_Type := 0;
   Seed     : U64 := 0;
   Use_Key  : Boolean := False;
   Key      : Secure.Key_Bytes := (others => 0);
   Overhead : Long_Float := 1.6;
   Pace_Us  : Natural := 0;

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
            elsif A = "--overhead" and then I < Argument_Count then
               I := I + 1; Overhead := Long_Float'Value (Argument (I));
            elsif A = "--pace-us" and then I < Argument_Count then
               I := I + 1; Pace_Us := Natural'Value (Argument (I));
            elsif A'Length >= 2 and then A (A'First .. A'First + 1) = "--" then
               Die ("unknown option " & A);
            else
               Pos := Pos + 1;
               case Pos is
                  when 1 => Seg_Path := To_Unbounded_String (A);
                  when 2 => Dst_Ip   := To_Unbounded_String (A);
                  when 3 => Port     := Port_Type'Value (A);
                  when 4 => Seed     := U64'Value (A);
                  when others => Die ("too many arguments");
               end case;
            end if;
         end;
         I := I + 1;
      end loop;
      if Pos < 4 then
         Die ("usage: wt_arch_send <seg> <ip> <port> <seed> "
              & "[--key HEX64] [--overhead F] [--pace-us N]");
      end if;
   end Parse_Cli;

   ---------------------------------------------------------------------------
   --  Socket
   ---------------------------------------------------------------------------
   Sock     : Socket_Type;
   Pace_Cnt : Natural := 0;

   procedure Open_Socket is
      Addr : Sock_Addr_Type;
   begin
      Create_Socket (Sock, Family_Inet, Socket_Datagram);
      Addr.Addr := Addresses (Get_Host_By_Name (To_String (Dst_Ip)), 1);
      Addr.Port := Port;
      Connect_Socket (Sock, Addr);
   end Open_Socket;

   procedure Send_Buf (Buf : Lt_Wire.Packet_Buffer) is
      Data : constant Wire_SEA := To_SEA (Buf);
      Last : Stream_Element_Offset;
   begin
      Send_Socket (Sock, Data, Last);
      if Pace_Us > 0 then
         Pace_Cnt := Pace_Cnt + 1;
         if Pace_Cnt >= 128 then
            delay Duration (Pace_Us * 128) / 1_000_000.0;
            Pace_Cnt := 0;
         end if;
      end if;
   exception
      when Socket_Error => null;   --  one-way link: loss is the codec's job
   end Send_Buf;

   ---------------------------------------------------------------------------
   --  Read the whole segment file into a fresh buffer.
   ---------------------------------------------------------------------------
   function Read_File (Path : String) return Byte_Ptr is
      F    : SIO.File_Type;
      Size : Natural;
      P    : Byte_Ptr;
      Blk  : Stream_Element_Array (1 .. 65536);   --  fixed: never on the heap
      Last : Stream_Element_Offset;
      Pos  : Natural := 0;
   begin
      if not Ada.Directories.Exists (Path) then
         Die ("no such file: " & Path);
      end if;
      Size := Natural (Ada.Directories.Size (Path));
      P := new Byte_Buf (0 .. Size - 1);
      SIO.Open (F, SIO.In_File, Path);
      while Pos < Size loop
         SIO.Read (F, Blk, Last);
         exit when Last < Blk'First;
         for I in Blk'First .. Last loop
            P (Pos) := WT.U8 (Blk (I));
            Pos := Pos + 1;
         end loop;
      end loop;
      SIO.Close (F);
      return P;
   end Read_File;

   --  Big-endian u32 store into the sealed-stream framing.
   procedure Put32 (Buf : in out Byte_Buf; At_Off : Natural; V : U32) is
   begin
      Buf (At_Off)     := WT.U8 (Shift_Right (V, 24) and 16#FF#);
      Buf (At_Off + 1) := WT.U8 (Shift_Right (V, 16) and 16#FF#);
      Buf (At_Off + 2) := WT.U8 (Shift_Right (V, 8) and 16#FF#);
      Buf (At_Off + 3) := WT.U8 (V and 16#FF#);
   end Put32;

begin
   Parse_Cli;

   declare
      Name  : constant String := Basename (To_String (Seg_Path));
      File  : Byte_Ptr := Read_File (To_String (Seg_Path));
      F_Len : constant Natural := File'Length;

      Plain_Len : constant Natural := Wal_Envelope.Hdr_Size + F_Len;
      Plain     : Byte_Ptr := new Byte_Buf (0 .. Plain_Len - 1);

      Stream : Byte_Ptr;
      SL     : Natural;
      Salt   : constant WT.U32 := Wt_Key.Random_Salt;
   begin
      if F_Len > Wal_Envelope.Max_Payload then
         Die ("segment larger than 16 MiB ceiling");
      end if;

      --  Build the envelope header.
      declare
         H  : Wal_Envelope.Header;
         HB : Wal_Envelope.Hdr_Bytes;
         NB : Wal_Envelope.Name_Buf := (others => 0);
         NL : constant Natural :=
           (if Name'Length <= Wal_Envelope.Fname_Max
            then Name'Length else Wal_Envelope.Fname_Max);
      begin
         for I in 1 .. NL loop
            NB (I) := WT.U8 (Character'Pos (Name (Name'First + I - 1)));
         end loop;
         if not Wal_Envelope.Safe_Name (NB, NL) then
            Die ("segment name is not a safe path component: " & Name);
         end if;
         H.Kind         := Wal_Envelope.Kind_Wal;
         H.Payload_Size := F_Len;
         H.Name         := NB;
         H.Name_Len     := NL;
         H.Total_Chunks :=
           WT.U32 ((Plain_Len + Chunk_Plain - 1) / Chunk_Plain);
         Wal_Envelope.Encode (H, HB);
         for I in HB'Range loop
            Plain (I) := HB (I);
         end loop;
      end;
      for I in 0 .. F_Len - 1 loop
         Plain (Wal_Envelope.Hdr_Size + I) := File (I);
      end loop;
      Free (File);

      --  Seal (or pass through).  Framing: [u32 n_chunks] then per chunk
      --  [u32 blob_len][blob_len bytes].  Cleartext mode ships Plain verbatim.
      if Use_Key then
         declare
            N_Chunks : constant Natural :=
              (Plain_Len + Chunk_Plain - 1) / Chunk_Plain;
            Cap : constant Natural :=
              4 + N_Chunks * 4 + Plain_Len + N_Chunks * Overhead_Sz;
            Pos : Natural := 0;
         begin
            Stream := new Byte_Buf (0 .. Cap - 1);
            Put32 (Stream.all, 0, U32 (N_Chunks)); Pos := 4;
            for C in 0 .. N_Chunks - 1 loop
               declare
                  Off  : constant Natural := C * Chunk_Plain;
                  CLen : constant Natural :=
                    (if Plain_Len - Off >= Chunk_Plain
                     then Chunk_Plain else Plain_Len - Off);
                  CB   : Secure.Plain_Buffer := (others => 0);
                  Blob : Secure.Blob_Buffer;
                  BLen : Secure.Blob_Len_T;
               begin
                  for I in 0 .. CLen - 1 loop
                     CB (I + 1) := Plain (Off + I);
                  end loop;
                  Wal_Sealed.Seal_Chunk
                    (CB, CLen, Key, Salt, 1, WT.U32 (C), Blob, BLen);
                  Put32 (Stream.all, Pos, U32 (BLen)); Pos := Pos + 4;
                  for I in 1 .. BLen loop
                     Stream (Pos + I - 1) := Blob (I);
                  end loop;
                  Pos := Pos + BLen;
               end;
            end loop;
            SL := Pos;
         end;
         Free (Plain);
      else
         Stream := Plain;
         SL     := Plain_Len;
         Plain  := null;
      end if;

      --  LT-encode the stream over UDP.
      Open_Socket;
      declare
         Num_Groups : constant Natural := (SL + Stride - 1) / Stride;
         N_Coding   : constant Natural :=
           Natural (Long_Float (K) * Overhead) + 1;
         Grp   : Group_Ptr := new Lt_Types.Symbol_Array (0 .. K - 1);
         Deg   : Lt_Types.Degree_Range;
         Ids   : Lt_Types.Id_Array (1 .. K);
         Coded : Lt_Types.Symbol;
         Buf   : Lt_Wire.Packet_Buffer;
      begin
         for G in 0 .. Num_Groups - 1 loop
            Grp.all := (others => Lt_Types.Zero_Symbol);
            for S in 0 .. K - 1 loop
               for B in 0 .. Data_Len - 1 loop
                  declare
                     Idx : constant Natural := G * Stride + S * Data_Len + B;
                  begin
                     exit when Idx >= SL;
                     Grp.all (S) (B) := Stream (Idx);
                  end;
               end loop;
            end loop;

            for Idx in 0 .. N_Coding - 1 loop
               declare
                  CSeed : constant U64 :=
                    Lt_Rng.Coding_Seed (Seed, U64 (G), U64 (Idx));
               begin
                  Lt_Encoder.Encode_Symbol (Grp.all, CSeed, Deg, Ids, Coded);
                  Lt_Wire.Serialize
                    (Name, U64 (SL), U32 (G), U32 (Idx), Coded, Buf);
                  Send_Buf (Buf);
               end;
            end loop;
         end loop;

         --  End-of-transfer trailer (5x for UDP robustness): carries SL and the
         --  group count in the scalar fields.
         Lt_Wire.Serialize
           (Name, U64 (SL), U32 (Num_Groups), Lt_Wire.Part_Eot,
            Lt_Types.Zero_Symbol, Buf);
         for I in 1 .. 5 loop
            Send_Buf (Buf);
         end loop;
         Free (Grp);

         Put_Line (Standard_Error,
           "[wt_arch_send] " & Name & ":" & F_Len'Image & " B ->"
           & SL'Image & " B ->" & Num_Groups'Image & " group(s),"
           & N_Coding'Image & " packets each"
           & (if Use_Key then " (encrypted)" else " (cleartext)"));
      end;

      Free (Stream);
   end;
end Wt_Arch_Send;
