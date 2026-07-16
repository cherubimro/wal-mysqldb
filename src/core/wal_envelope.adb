--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later

package body Wal_Envelope with SPARK_Mode => On is

   --  Field offsets, big-endian.  Held identical to the C original's layout so
   --  the format stays recognisable; bytes 24..39 were the MD5 and are now
   --  reserved (integrity is the AEAD tag's job, see the spec).
   Off_Magic   : constant := 0;    --  U32
   Off_Version : constant := 4;    --  U16
   Off_Kind    : constant := 6;    --  U8
   Off_Flags   : constant := 7;    --  U8
   Off_Total   : constant := 8;    --  U32
   Off_Chunk   : constant := 12;   --  U32
   Off_Size    : constant := 16;   --  U64
   --  24 .. 39  reserved (was md5[16])
   Off_Time    : constant := 40;   --  U64
   Off_Seq     : constant := 48;   --  U32
   Off_Name    : constant := 52;   --  64 bytes
   Off_Parent  : constant := 116;  --  64 bytes
   --  180 .. 255  reserved

   ----------------------------------------------------------------------------
   --  Big-endian scalar put/get.  All operands are modular, so the shifts and
   --  the assembly below cannot overflow: the proof reduces to index safety,
   --  and every index here is a compile-time constant plus a bounded offset.
   ----------------------------------------------------------------------------

   procedure Put16 (Buf : in out Hdr_Bytes; At_Off : Hdr_Index; V : U16)
     with Pre => At_Off <= Hdr_Size - 2
   is
   begin
      Buf (At_Off)     := U8 (Shift_Right (V, 8) and 16#FF#);
      Buf (At_Off + 1) := U8 (V and 16#FF#);
   end Put16;

   procedure Put32 (Buf : in out Hdr_Bytes; At_Off : Hdr_Index; V : U32)
     with Pre => At_Off <= Hdr_Size - 4
   is
   begin
      Buf (At_Off)     := U8 (Shift_Right (V, 24) and 16#FF#);
      Buf (At_Off + 1) := U8 (Shift_Right (V, 16) and 16#FF#);
      Buf (At_Off + 2) := U8 (Shift_Right (V, 8) and 16#FF#);
      Buf (At_Off + 3) := U8 (V and 16#FF#);
   end Put32;

   procedure Put64 (Buf : in out Hdr_Bytes; At_Off : Hdr_Index; V : U64)
     with Pre => At_Off <= Hdr_Size - 8
   is
   begin
      for I in 0 .. 7 loop
         Buf (At_Off + I) :=
           U8 (Shift_Right (V, (7 - I) * 8) and 16#FF#);
         pragma Loop_Invariant (True);
      end loop;
   end Put64;

   function Get16 (Buf : Hdr_Bytes; At_Off : Hdr_Index) return U16 is
     (Shift_Left (U16 (Buf (At_Off)), 8) or U16 (Buf (At_Off + 1)))
     with Pre => At_Off <= Hdr_Size - 2;

   function Get32 (Buf : Hdr_Bytes; At_Off : Hdr_Index) return U32 is
     (Shift_Left (U32 (Buf (At_Off)), 24)
        or Shift_Left (U32 (Buf (At_Off + 1)), 16)
        or Shift_Left (U32 (Buf (At_Off + 2)), 8)
        or U32 (Buf (At_Off + 3)))
     with Pre => At_Off <= Hdr_Size - 4;

   function Get64 (Buf : Hdr_Bytes; At_Off : Hdr_Index) return U64 is
     (Shift_Left (U64 (Get32 (Buf, At_Off)), 32) or U64 (Get32 (Buf, At_Off + 4)))
     with Pre => At_Off <= Hdr_Size - 8;

   --  Wire encoding of the message kind.  Kept explicit (not 'Pos) so a stray
   --  byte cannot become a valid kind by accident.
   function Kind_To_Byte (K : Msg_Kind) return U8 is
     (case K is
         when Kind_Wal      => 1,
         when Kind_Bb_Chunk => 2,
         when Kind_Bb_Meta  => 3,
         when Kind_Timeline => 4);

   ----------------------------------------------------------------------------
   --  Encode
   ----------------------------------------------------------------------------

   procedure Encode (H : Header; Buf : out Hdr_Bytes) is
   begin
      Buf := (others => 0);

      Put32 (Buf, Off_Magic, Magic);
      Put16 (Buf, Off_Version, Version);
      Buf (Off_Kind)  := Kind_To_Byte (H.Kind);
      Buf (Off_Flags) := H.Flags;
      Put32 (Buf, Off_Total, H.Total_Chunks);
      Put32 (Buf, Off_Chunk, H.Chunk_Index);
      Put64 (Buf, Off_Size, U64 (H.Payload_Size));
      Put64 (Buf, Off_Time, H.Timestamp);
      Put32 (Buf, Off_Seq, H.Seq_No);

      --  Names are NUL-padded to their fixed field width.
      for I in 1 .. Fname_Max loop
         Buf (Off_Name + I - 1) :=
           (if I <= H.Name_Len then H.Name (I) else 0);
         pragma Loop_Invariant (True);
      end loop;

      for I in 1 .. Parent_Max loop
         Buf (Off_Parent + I - 1) :=
           (if I <= H.Parent_Len then H.Parent (I) else 0);
         pragma Loop_Invariant (True);
      end loop;
   end Encode;

   ----------------------------------------------------------------------------
   --  Parse
   ----------------------------------------------------------------------------

   --  Lift a NUL-terminated fixed field into (buffer, length).  Stops at the
   --  first NUL; bytes after it are ignored, so a name cannot be smuggled past
   --  a NUL.  The extracted length is what Safe_Name is then checked against,
   --  which is what makes the "no NUL-splicing" claim in the spec true.
   procedure Lift_Name
     (Buf     : Hdr_Bytes;
      At_Off  : Hdr_Index;
      N       : out Name_Buf;
      Len     : out Name_Len_T)
     with Pre => At_Off <= Hdr_Size - Fname_Max
   is
      Done : Boolean := False;
   begin
      N   := (others => 0);
      Len := 0;
      for I in 1 .. Fname_Max loop
         declare
            B : constant U8 := Buf (At_Off + I - 1);
         begin
            if not Done then
               if B = 0 then
                  Done := True;
               else
                  N (I) := B;
                  Len   := I;
               end if;
            end if;
         end;
         --  While no NUL has been seen, Len tracks I exactly; that is what lets
         --  the prover conclude the freshly written N (I) EXTENDS an already
         --  full 1 .. I-1 prefix rather than a possibly shorter one.
         pragma Loop_Invariant (Len <= I);
         pragma Loop_Invariant (if not Done then Len = I);
         pragma Loop_Invariant (for all J in 1 .. Len => N (J) = Buf (At_Off + J - 1));
      end loop;
   end Lift_Name;

   procedure Parse (Buf : Hdr_Bytes; H : out Header; Valid : out Boolean) is
      Kind_Raw : U8;
      Size_Raw : U64;
   begin
      H     := (Kind         => Kind_Wal,
                Flags        => 0,
                Total_Chunks => 0,
                Chunk_Index  => 0,
                Payload_Size => 0,
                Timestamp    => 0,
                Seq_No       => 0,
                Name         => (others => 0),
                Name_Len     => 0,
                Parent       => (others => 0),
                Parent_Len   => 0);
      Valid := False;

      if Get32 (Buf, Off_Magic) /= Magic then
         return;
      end if;

      if Get16 (Buf, Off_Version) /= Version then
         return;
      end if;

      Kind_Raw := Buf (Off_Kind);
      case Kind_Raw is
         when 1      => H.Kind := Kind_Wal;
         when 2      => H.Kind := Kind_Bb_Chunk;
         when 3      => H.Kind := Kind_Bb_Meta;
         when 4      => H.Kind := Kind_Timeline;
         when others => return;      --  unknown kind: drop, never guess
      end case;

      --  A hostile length must not become an index later.  Range-check it here,
      --  once, so Payload_Size's own subtype carries the bound from now on.
      Size_Raw := Get64 (Buf, Off_Size);
      if Size_Raw > U64 (Max_Payload) then
         return;
      end if;

      H.Flags        := Buf (Off_Flags);
      H.Total_Chunks := Get32 (Buf, Off_Total);
      H.Chunk_Index  := Get32 (Buf, Off_Chunk);
      H.Payload_Size := Payload_Len_T (Size_Raw);
      H.Timestamp    := Get64 (Buf, Off_Time);
      H.Seq_No       := Get32 (Buf, Off_Seq);

      Lift_Name (Buf, Off_Name, H.Name, H.Name_Len);
      Lift_Name (Buf, Off_Parent, H.Parent, H.Parent_Len);

      --  THE path-traversal gate.  Everything downstream may treat H.Name as a
      --  bare filename because of this check -- and the postcondition hands
      --  that fact to the caller as a proof obligation discharged here.
      if not Safe_Name (H.Name, H.Name_Len) then
         H.Name     := (others => 0);
         H.Name_Len := 0;
         return;
      end if;

      Valid := True;
   end Parse;

end Wal_Envelope;
