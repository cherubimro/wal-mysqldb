--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later
--
--  Wal_Sealed -- authenticated encryption of an object too big to hold at once.
--
--  A binlog is 16 MiB; the AEAD works on at most 64 KiB.  So the sealed
--  form of an object is a SEQUENCE of independently-sealed chunks:
--
--      plaintext  = [ envelope header (256 B) | payload ]
--      sealed     = seal(chunk 0) | seal(chunk 1) | ... | seal(chunk n-1)
--      each seal  = [ nonce (12) | tag (16) | ciphertext ]
--
--  and it is that sealed byte stream -- not the binlog -- that the LT
--  fountain coder fragments and blasts at the diode.  Encrypt-then-encode, so
--  the erasure code protects ciphertext and a forged packet cannot become
--  plaintext: a bad tag is dropped, never written to the archive.
--
--  Chunking alone is not enough, and this is the subtle part.  Every chunk is a
--  valid sealed object in its own right, so the tag stops an attacker forging
--  one -- but it does NOT stop them REPLAYING or REORDERING chunks that were
--  legitimately sealed.  Chunk 5 of yesterday's segment carries a perfectly
--  good tag.  Splice it in where chunk 3 belongs and you have corrupted a binlog
--  segment using nothing but authentic material.
--
--  So position is bound into the nonce, which Poly1305 authenticates:
--
--      nonce = Salt (4) | File_Seq (4) | Chunk_Index (4)
--
--  Salt is random per sender run (never reused across runs), File_Seq is the
--  object's sequence number, Chunk_Index is the position.  Open_Chunk demands
--  the Chunk_Index in the nonce equal the position it is being opened AT, and
--  hands back File_Seq so the caller can demand every chunk of an object agree
--  on it.  A chunk out of place therefore fails, even though its tag is sound.

with Wire_Types; use Wire_Types;
with Secure;

package Wal_Sealed with SPARK_Mode => On is

   Chunk_Max : constant := Secure.Max_Plain;              --  65536
   Overhead  : constant := Secure.Overhead;               --  28 = nonce + tag
   Blob_Max  : constant := Chunk_Max + Overhead;

   subtype Chunk_Buf is Secure.Plain_Buffer;              --  1 .. 65536
   subtype Blob_Buf  is Secure.Blob_Buffer;               --  1 .. 65564

   subtype Chunk_Len_T is Natural range 0 .. Chunk_Max;
   subtype Blob_Len_T  is Natural range 0 .. Blob_Max;

   subtype Key_Bytes is Secure.Key_Bytes;

   --  How many chunks an object of Total plaintext bytes needs.
   function Chunks_For (Total : Natural) return Natural is
     ((Total + Chunk_Max - 1) / Chunk_Max)
     with Pre => Total <= Natural'Last - Chunk_Max;

   procedure Seal_Chunk
     (Plain     : Chunk_Buf;
      Plain_Len : Chunk_Len_T;
      Key       : Key_Bytes;
      Salt      : U32;
      File_Seq  : U32;
      Chunk_Idx : U32;
      Blob      : out Blob_Buf;
      Blob_Len  : out Blob_Len_T)
     with Pre  => Plain_Len >= 1,
          Post => Blob_Len = Plain_Len + Overhead;

   --  Ok is False if the tag fails (forged, tampered, wrong key, or a mis-decode
   --  from the erasure coder) OR if the chunk is authentic but is not the chunk
   --  that belongs at Expect_Idx.  File_Seq is the sequence number the sender
   --  bound into the nonce; the caller must check every chunk of an object
   --  reports the same one.
   procedure Open_Chunk
     (Blob      : Blob_Buf;
      Blob_Len  : Blob_Len_T;
      Key       : Key_Bytes;
      Expect_Idx : U32;
      Plain     : out Chunk_Buf;
      Plain_Len : out Chunk_Len_T;
      File_Seq  : out U32;
      Ok        : out Boolean);

end Wal_Sealed;
