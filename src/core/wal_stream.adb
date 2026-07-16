--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later

package body Wal_Stream with SPARK_Mode => On is

   Off_Magic   : constant := 0;    --  U32
   Off_Session : constant := 4;    --  U32
   Off_Seq     : constant := 8;    --  U32
   Off_Flags   : constant := 12;   --  U16
   Off_Len     : constant := 14;   --  U16
   Off_Name    : constant := 16;   --  24 bytes
   Off_Offset  : constant := 40;   --  U32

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

   function Get16 (Buf : Hdr_Bytes; At_Off : Hdr_Index) return U16 is
     (Shift_Left (U16 (Buf (At_Off)), 8) or U16 (Buf (At_Off + 1)))
     with Pre => At_Off <= Hdr_Size - 2;

   function Get32 (Buf : Hdr_Bytes; At_Off : Hdr_Index) return U32 is
     (Shift_Left (U32 (Buf (At_Off)), 24)
        or Shift_Left (U32 (Buf (At_Off + 1)), 16)
        or Shift_Left (U32 (Buf (At_Off + 2)), 8)
        or U32 (Buf (At_Off + 3)))
     with Pre => At_Off <= Hdr_Size - 4;

   ----------------------------------------------------------------------------

   procedure Encode (I : Info; Buf : out Hdr_Bytes) is
      Flags : constant U16 :=
        (if I.Kind = Segment_Complete then Flag_Segment_Complete else 0);
      Len   : constant U16 :=
        (if I.Kind = Data then U16 (Page_Size) else 0);
   begin
      Buf := (others => 0);

      Put32 (Buf, Off_Magic, Magic);
      Put32 (Buf, Off_Session, I.Session_Id);
      Put32 (Buf, Off_Seq, I.Seq_No);
      Put16 (Buf, Off_Flags, Flags);
      Put16 (Buf, Off_Len, Len);

      for J in 1 .. Seg_Name_Len loop
         Buf (Off_Name + J - 1) :=
           (if J <= I.Name_Len then I.Name (J) else 0);
         pragma Loop_Invariant (True);
      end loop;

      Put32 (Buf, Off_Offset, (if I.Kind = Data then U32 (I.Offset) else 0));
   end Encode;

   ----------------------------------------------------------------------------

   procedure Lift_Seg (Buf : Hdr_Bytes; N : out Seg_Name; Len : out Name_Len_T)
   is
      Done : Boolean := False;
   begin
      N   := (others => 0);
      Len := 0;
      for I in 1 .. Seg_Name_Len loop
         declare
            B : constant U8 := Buf (Off_Name + I - 1);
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
         pragma Loop_Invariant (Len <= I);
      end loop;
   end Lift_Seg;

   procedure Parse (Buf : Hdr_Bytes; I : out Info; Valid : out Boolean) is
      Flags   : U16;
      Len     : U16;
      Off_Raw : U32;
   begin
      I     := (Kind       => Data,
                Session_Id => 0,
                Seq_No     => 0,
                Name       => (others => 0),
                Name_Len   => 0,
                Offset     => 0);
      Valid := False;

      if Get32 (Buf, Off_Magic) /= Magic then
         return;
      end if;

      Flags := Get16 (Buf, Off_Flags);
      Len   := Get16 (Buf, Off_Len);

      --  Exactly two shapes are legal.  Anything else -- a control packet
      --  claiming a payload, a data packet with a short one -- is dropped.
      if (Flags and Flag_Segment_Complete) /= 0 then
         if Len /= 0 then
            return;
         end if;
         I.Kind := Segment_Complete;
      else
         if Len /= U16 (Page_Size) then
            return;
         end if;
         I.Kind := Data;
      end if;

      I.Session_Id := Get32 (Buf, Off_Session);
      I.Seq_No     := Get32 (Buf, Off_Seq);

      Lift_Seg (Buf, I.Name, I.Name_Len);

      if not Safe_Seg (I.Name, I.Name_Len) then
         I.Name     := (others => 0);
         I.Name_Len := 0;
         return;
      end if;

      --  THE out-of-bounds gate.  A data packet's offset must be page-aligned
      --  and strictly inside the segment; only then does it get to be an
      --  Offset_T, from which Page_Of is total.  A control packet has no offset.
      if I.Kind = Data then
         Off_Raw := Get32 (Buf, Off_Offset);
         if Off_Raw mod U32 (Page_Size) /= 0
           or else Off_Raw > U32 (Seg_Size - Page_Size)
         then
            return;
         end if;
         I.Offset := Offset_T (Off_Raw);
      end if;

      Valid := True;
   end Parse;

end Wal_Stream;
