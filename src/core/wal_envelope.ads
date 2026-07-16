--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later
--
--  Wal_Envelope -- the 256-byte archive envelope, proven.
--
--  Every object shipped through the diode in archive mode (a 16 MiB binlog
--  segment, a base-backup chunk, a timeline history file) is prefixed by this
--  fixed header.  It names the object, so the receiver can place it in the
--  archive directory under its ORIGINAL binlog name -- the transport does
--  not carry filenames.
--
--  The header lives INSIDE the AEAD-sealed plaintext (see Wal_Sealed), so it is
--  both encrypted and authenticated: a tampered filename, sequence number or
--  length breaks the Poly1305 tag and the whole object is dropped.  It
--  therefore carries no checksum field of its own -- integrity is the tag's job.
--  (v1 of this format, in the C original, carried an MD5 here.  MD5 is a
--  corruption check, not an authenticator: on a one-way fibre anyone able to
--  inject frames could forge a binlog with a matching MD5, and replaying
--  WAL is arbitrary write access to the mirror.  Hence v2 and the AEAD.)
--
--  SECURITY, and the reason this parser is proven rather than reviewed: the
--  receiver builds a path as `archive_dir/<filename>` from a field that came
--  off the wire.  A name like "../../etc/cron.d/x" would escape the archive
--  directory.  Parse therefore *proves* the name is a bare, safe filename --
--  no '/', no "..", no NUL-splicing, no control bytes, non-empty -- and yields
--  Valid => False otherwise.  The shell may concatenate the name it gets from
--  here without any further check; that obligation is discharged, not assumed.

with Wire_Types; use Wire_Types;

package Wal_Envelope with SPARK_Mode => On is

   Hdr_Size : constant := 256;

   Magic   : constant U32 := 16#5741_4C4D#;   --  "WALM"
   Version : constant U16 := 2;               --  2 = AEAD (v1 was MD5)

   --  Bounded so the shell can size buffers from these and the proof knows the
   --  bounds structurally.  16 MiB is MariaDB's default max_binlog_size; a base
   --  backup is shipped in chunks of at most this size, so one bound covers all.
   Max_Payload : constant := 16 * 1024 * 1024;

   Fname_Max  : constant := 64;
   Parent_Max : constant := 64;

   type Msg_Kind is (Kind_Wal, Kind_Bb_Chunk, Kind_Bb_Meta, Kind_Timeline);

   subtype Hdr_Index is Natural range 0 .. Hdr_Size - 1;
   type Hdr_Bytes is array (Hdr_Index) of U8;

   subtype Name_Len_T    is Natural range 0 .. Fname_Max;
   subtype Payload_Len_T is Natural range 0 .. Max_Payload;

   --  A name is stored as a fixed buffer plus a length; the bytes beyond Len
   --  are meaningless.  Keeping it unbounded-free keeps the core allocation-free.
   type Name_Buf is array (1 .. Fname_Max) of U8;

   type Header is record
      Kind         : Msg_Kind    := Kind_Wal;
      Flags        : U8          := 0;
      Total_Chunks : U32         := 0;   --  count of AEAD-sealed chunks
      Chunk_Index  : U32         := 0;
      Payload_Size : Payload_Len_T := 0;
      Timestamp    : U64         := 0;
      Seq_No       : U32         := 0;
      Name         : Name_Buf    := (others => 0);
      Name_Len     : Name_Len_T  := 0;
      Parent       : Name_Buf    := (others => 0);
      Parent_Len   : Name_Len_T  := 0;
   end record;

   --  True iff B is safe to use as a path component: printable ASCII, and none
   --  of the bytes that give a path meaning.  '/' is excluded outright; '.' is
   --  allowed (WAL history files are "00000002.history") but a name that is
   --  entirely dots, or that starts with a dot, is rejected by Safe_Name below,
   --  which kills "." and "..".
   function Safe_Byte (B : U8) return Boolean is
     (B in 16#30# .. 16#39#      --  0-9
        | 16#41# .. 16#5A#       --  A-Z
        | 16#61# .. 16#7A#       --  a-z
        | 16#2E#                 --  '.'
        | 16#5F#                 --  '_'
        | 16#2D#);               --  '-'

   --  A safe filename: non-empty, every byte safe, and not beginning with '.'
   --  (which excludes ".", ".." and any hidden/relative form).  Because '/' is
   --  not a Safe_Byte, no name accepted here can contain a directory separator,
   --  so `dir & "/" & name` cannot escape `dir`.
   function Safe_Name (N : Name_Buf; Len : Name_Len_T) return Boolean is
     (Len >= 1
        and then N (1) /= 16#2E#
        and then (for all I in 1 .. Len => Safe_Byte (N (I))));

   --  Serialize H into Buf (big-endian, "network order", as the C original).
   --  Total, not partial: every Header value has a representation.
   procedure Encode (H : Header; Buf : out Hdr_Bytes)
     with Pre => Safe_Name (H.Name, H.Name_Len);

   --  Parse Buf.  Valid => False on a bad magic/version/kind, an out-of-range
   --  payload size, or an unsafe name -- never a run-time error, whatever the
   --  256 bytes contain.  When Valid, the name is proven safe to use as a path
   --  component.
   procedure Parse (Buf : Hdr_Bytes; H : out Header; Valid : out Boolean)
     with Post => (if Valid then Safe_Name (H.Name, H.Name_Len));

end Wal_Envelope;
