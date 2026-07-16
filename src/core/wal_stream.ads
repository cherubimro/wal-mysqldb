--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later
--
--  Wal_Stream -- the 44-byte real-time page header, proven.
--
--  Streaming mode ships individual 8 KiB binlog pages as MariaDB writes them,
--  bringing standby lag from ~60 s (wait for a full 16 MiB segment) down to
--  ~100 ms.  Each page names the segment it belongs to and its byte offset
--  within it; the receiver writes it at that offset and ticks a bitmap
--  (Wal_Segment) until the segment is whole.
--
--  There is no handshake on a one-way link, so Session_Id (random per sender
--  run) is how the receiver notices the sender restarted and stops mixing
--  pages from two different lives of the same segment.
--
--  SECURITY.  Two fields off the wire become dangerous if trusted naively, and
--  both obligations are discharged here rather than in the shell:
--
--    * Offset indexes a page slot.  A hostile or corrupt offset must not turn
--      into an out-of-bounds write.  Parse proves Offset is 8 KiB-aligned and
--      strictly inside the segment, so Offset / Page_Size is provably a valid
--      page number (see Wal_Segment.Page_Of).
--    * Segment is used as a path component (staging_dir/<segment>.partial), so
--      it gets the same no-'/', no-"..", no-NUL-splice gate as the archive
--      envelope's filename.
--
--  The page itself is carried AEAD-sealed and Reed-Solomon-protected (a bare
--  8 236-byte datagram would be IP-fragmented, and one lost fragment would cost
--  the whole page); this header is what the sealed plaintext begins with.

with Wire_Types; use Wire_Types;
with Wal_Envelope;

package Wal_Stream with SPARK_Mode => On is

   Hdr_Size : constant := 44;

   Magic : constant U32 := 16#5741_4C53#;   --  "WALS"

   Page_Size     : constant := 8192;
   Pages_Per_Seg : constant := 2048;                    --  16 MiB / 8 KiB
   Seg_Size      : constant := Pages_Per_Seg * Page_Size;

   Seg_Name_Len : constant := 24;   --  e.g. "000000010000000000000001"

   Flag_Segment_Complete : constant U16 := 16#0001#;

   subtype Hdr_Index is Natural range 0 .. Hdr_Size - 1;
   type Hdr_Bytes is array (Hdr_Index) of U8;

   type Seg_Name is array (1 .. Seg_Name_Len) of U8;

   subtype Name_Len_T is Natural range 0 .. Seg_Name_Len;
   subtype Offset_T   is Natural range 0 .. Seg_Size - Page_Size;
   subtype Page_No    is Natural range 0 .. Pages_Per_Seg - 1;

   --  A control packet carries no page; a data packet carries exactly one.
   type Pkt_Kind is (Data, Segment_Complete);

   type Info is record
      Kind       : Pkt_Kind   := Data;
      Session_Id : U32        := 0;
      Seq_No     : U32        := 0;
      Name       : Seg_Name   := (others => 0);
      Name_Len   : Name_Len_T := 0;
      Offset     : Offset_T   := 0;   --  meaningful only when Kind = Data
   end record;

   --  Same gate as the archive envelope's, over the 24-byte field.
   function Safe_Seg (N : Seg_Name; Len : Name_Len_T) return Boolean is
     (Len >= 1
        and then N (1) /= 16#2E#
        and then (for all I in 1 .. Len => Wal_Envelope.Safe_Byte (N (I))));

   --  The page slot an offset denotes.  Total on Offset_T because the subtype
   --  already carries "inside the segment", and alignment is checked by Parse;
   --  an unaligned offset never reaches here.
   function Page_Of (Off : Offset_T) return Page_No is
     (Off / Page_Size)
     with Post => Page_Of'Result * Page_Size <= Off;

   procedure Encode (I : Info; Buf : out Hdr_Bytes)
     with Pre => Safe_Seg (I.Name, I.Name_Len);

   --  Valid => False on bad magic, a length that is neither 0 nor Page_Size, an
   --  unaligned or out-of-segment offset, or an unsafe segment name.  Never a
   --  run-time error, whatever the 44 bytes contain.
   procedure Parse (Buf : Hdr_Bytes; I : out Info; Valid : out Boolean)
     with Post => (if Valid then Safe_Seg (I.Name, I.Name_Len));

end Wal_Stream;
