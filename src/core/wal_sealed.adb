--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later

package body Wal_Sealed with SPARK_Mode => On is

   --  Nonce layout (12 bytes, big-endian):  Salt | File_Seq | Chunk_Index
   procedure Make_Nonce
     (Salt      : U32;
      File_Seq  : U32;
      Chunk_Idx : U32;
      N         : out Secure.Nonce_Bytes)
   is
      procedure Put (At_Off : Natural; V : U32)
        with Pre => At_Off in 1 .. Secure.Nonce_Len - 3
      is
      begin
         N (At_Off)     := U8 (Shift_Right (V, 24) and 16#FF#);
         N (At_Off + 1) := U8 (Shift_Right (V, 16) and 16#FF#);
         N (At_Off + 2) := U8 (Shift_Right (V, 8) and 16#FF#);
         N (At_Off + 3) := U8 (V and 16#FF#);
      end Put;
   begin
      N := (others => 0);
      Put (1, Salt);
      Put (5, File_Seq);
      Put (9, Chunk_Idx);
   end Make_Nonce;

   --  Read back the two nonce fields the receiver must cross-check.  The nonce
   --  is the first Nonce_Len bytes of the blob (Secure.Seal puts it there), and
   --  it is authenticated by the tag -- so if these bytes were altered, Open
   --  below fails anyway.  We read them to check PLACEMENT, which the tag alone
   --  cannot: an authentic chunk in the wrong position.
   function Get32 (B : Blob_Buf; At_Off : Natural) return U32 is
     (Shift_Left (U32 (B (At_Off)), 24)
        or Shift_Left (U32 (B (At_Off + 1)), 16)
        or Shift_Left (U32 (B (At_Off + 2)), 8)
        or U32 (B (At_Off + 3)))
     with Pre => At_Off in 1 .. Secure.Nonce_Len - 3;

   ----------------------------------------------------------------------------

   procedure Seal_Chunk
     (Plain     : Chunk_Buf;
      Plain_Len : Chunk_Len_T;
      Key       : Key_Bytes;
      Salt      : U32;
      File_Seq  : U32;
      Chunk_Idx : U32;
      Blob      : out Blob_Buf;
      Blob_Len  : out Blob_Len_T)
   is
      N : Secure.Nonce_Bytes;
   begin
      Make_Nonce (Salt, File_Seq, Chunk_Idx, N);
      Secure.Seal (Plain, Plain_Len, Key, N, Blob, Blob_Len);
   end Seal_Chunk;

   ----------------------------------------------------------------------------

   procedure Open_Chunk
     (Blob       : Blob_Buf;
      Blob_Len   : Blob_Len_T;
      Key        : Key_Bytes;
      Expect_Idx : U32;
      Plain      : out Chunk_Buf;
      Plain_Len  : out Chunk_Len_T;
      File_Seq   : out U32;
      Ok         : out Boolean)
   is
      Got_Idx : U32;
   begin
      Plain     := (others => 0);
      Plain_Len := 0;
      File_Seq  := 0;
      Ok        := False;

      --  Too short to even hold a nonce and a tag: not a chunk.
      if Blob_Len <= Overhead then
         return;
      end if;

      --  Verify the tag first.  Everything after this point is authentic
      --  material -- the question that remains is whether it is authentic
      --  material that belongs HERE.
      Secure.Open (Blob, Blob_Len, Key, Plain, Plain_Len, Ok);
      if not Ok then
         Plain     := (others => 0);
         Plain_Len := 0;
         return;
      end if;

      File_Seq := Get32 (Blob, 5);
      Got_Idx  := Get32 (Blob, 9);

      --  Authentic, but spliced in from somewhere else.  Refuse it: an attacker
      --  who can replay old traffic must not be able to rebuild a binlog
      --  out of correctly-tagged pieces of other ones.
      if Got_Idx /= Expect_Idx then
         Plain     := (others => 0);
         Plain_Len := 0;
         File_Seq  := 0;
         Ok        := False;
         return;
      end if;
   end Open_Chunk;

end Wal_Sealed;
