--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later
--
--  Functional sanity for the proven core.  The proof establishes that none of
--  this can fault; these tests establish that it computes the right answer,
--  which is a different question (docs/ASSURANCE.md 3.2).
--
--  This is also the PROOF ANCHOR: it `with`s every core unit, so gnatprove's
--  default (mains-closure) analysis covers the whole core in one pass, while
--  --no-subprojects keeps the separately-proven SPARKNaCl bodies out of scope.

pragma SPARK_Mode (Off);   --  test harness: I/O, heap

with Ada.Text_IO;            use Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with Wire_Types;             use Wire_Types;
with Wal_Envelope;
with Wal_Stream;
with Wal_Segment;
with Wal_Sealed;      --  pulls Secure -> SPARKNaCl (contracts only)
with Relay;           --  pulls Rs, Rs_Matrix, Gf256, Diode_Wire
with Lt_Types;
with Lt_Rng;
with Lt_Encoder;
with Lt_Decoder_Std;

procedure Test_Core is

   Failures : Natural := 0;

   procedure Check (What : String; Cond : Boolean) is
   begin
      if not Cond then
         Put_Line ("  FAIL: " & What);
         Failures := Failures + 1;
      end if;
   end Check;

   function N64 (S : String) return Wal_Envelope.Name_Buf is
      R : Wal_Envelope.Name_Buf := (others => 0);
   begin
      for I in S'Range loop
         R (I - S'First + 1) := U8 (Character'Pos (S (I)));
      end loop;
      return R;
   end N64;

   function N24 (S : String) return Wal_Stream.Seg_Name is
      R : Wal_Stream.Seg_Name := (others => 0);
   begin
      for I in S'Range loop
         R (I - S'First + 1) := U8 (Character'Pos (S (I)));
      end loop;
      return R;
   end N24;

   Seg_Name_Str : constant String := "000000010000000000000005";

begin
   ---------------------------------------------------------------------------
   Put_Line ("== envelope: round-trip ==");
   declare
      use Wal_Envelope;
      H  : Header;
      H2 : Header;
      B  : Hdr_Bytes;
      Ok : Boolean;
   begin
      H.Kind         := Kind_Wal;
      H.Total_Chunks := 257;
      H.Payload_Size := 16 * 1024 * 1024;
      H.Seq_No       := 42;
      H.Timestamp    := 16#DEAD_BEEF_CAFE_1234#;
      H.Name         := N64 (Seg_Name_Str);
      H.Name_Len     := Seg_Name_Str'Length;

      Encode (H, B);
      Parse (B, H2, Ok);

      Check ("valid", Ok);
      Check ("kind", H2.Kind = Kind_Wal);
      Check ("chunks", H2.Total_Chunks = 257);
      Check ("size", H2.Payload_Size = 16 * 1024 * 1024);
      Check ("seq", H2.Seq_No = 42);
      Check ("timestamp", H2.Timestamp = 16#DEAD_BEEF_CAFE_1234#);
      Check ("name len", H2.Name_Len = Seg_Name_Str'Length);
      Check ("name bytes",
             (for all I in 1 .. H2.Name_Len => H2.Name (I) = H.Name (I)));
   end;

   ---------------------------------------------------------------------------
   Put_Line ("== envelope: hostile input is rejected, never faults ==");
   declare
      use Wal_Envelope;
      H  : Header;
      B  : Hdr_Bytes;
      Ok : Boolean;
   begin
      B := (others => 0);
      Parse (B, H, Ok);
      Check ("all-zero rejected", not Ok);

      B := (others => 16#FF#);
      Parse (B, H, Ok);
      Check ("all-FF rejected", not Ok);

      declare
         Good : Header;
         GB   : Hdr_Bytes;
      begin
         Good.Name     := N64 (Seg_Name_Str);
         Good.Name_Len := Seg_Name_Str'Length;
         Encode (Good, GB);
         for I in Hdr_Index loop
            for Delta_V in 1 .. 3 loop
               B := GB;
               B (I) := B (I) xor U8 (Delta_V * 85);
               Parse (B, H, Ok);   --  must not raise
            end loop;
         end loop;
         Check ("mutations survived", True);
      end;
   end;

   ---------------------------------------------------------------------------
   Put_Line ("== envelope: PATH TRAVERSAL is refused ==");
   declare
      use Wal_Envelope;
      H  : Header;
      B  : Hdr_Bytes;
      Ok : Boolean;

      procedure Forge (Name : String; Expect_Ok : Boolean; What : String) is
         Good : Header;
      begin
         Good.Name     := N64 (Seg_Name_Str);
         Good.Name_Len := Seg_Name_Str'Length;
         Encode (Good, B);
         for I in 1 .. 64 loop
            B (52 + I - 1) :=
              (if I <= Name'Length
               then U8 (Character'Pos (Name (Name'First + I - 1)))
               else 0);
         end loop;
         Parse (B, H, Ok);
         Check (What, Ok = Expect_Ok);
      end Forge;
   begin
      Forge ("../../etc/cron.d/pwn", False, "../../etc/... refused");
      Forge ("..", False, "'..' refused");
      Forge (".", False, "'.' refused");
      Forge ("/etc/passwd", False, "absolute path refused");
      Forge ("a/b", False, "embedded slash refused");
      Forge (".hidden", False, "leading dot refused");
      Forge ("", False, "empty name refused");
      Forge ("00000002.history", True, "history file accepted");
      Forge (Seg_Name_Str, True, "plain segment accepted");
   end;

   ---------------------------------------------------------------------------
   Put_Line ("== stream header: round-trip + bounds ==");
   declare
      use Wal_Stream;
      I1, I2 : Info;
      B      : Hdr_Bytes;
      Ok     : Boolean;
   begin
      I1.Kind       := Data;
      I1.Session_Id := 16#1234_5678#;
      I1.Seq_No     := 99;
      I1.Name       := N24 (Seg_Name_Str);
      I1.Name_Len   := Seg_Name_Str'Length;
      I1.Offset     := 40960;

      Encode (I1, B);
      Parse (B, I2, Ok);

      Check ("valid", Ok);
      Check ("kind data", I2.Kind = Data);
      Check ("session", I2.Session_Id = 16#1234_5678#);
      Check ("offset", I2.Offset = 40960);
      Check ("page_of", Page_Of (I2.Offset) = 5);

      I1.Kind := Segment_Complete;
      Encode (I1, B);
      Parse (B, I2, Ok);
      Check ("control valid", Ok);
      Check ("control kind", I2.Kind = Segment_Complete);
   end;

   ---------------------------------------------------------------------------
   Put_Line ("== stream header: OUT-OF-BOUNDS offsets are refused ==");
   declare
      use Wal_Stream;
      I1, I2 : Info;
      B      : Hdr_Bytes;
      Ok     : Boolean;

      procedure Forge_Off (Raw : U32; Expect_Ok : Boolean; What : String) is
      begin
         I1.Kind     := Data;
         I1.Name     := N24 (Seg_Name_Str);
         I1.Name_Len := Seg_Name_Str'Length;
         I1.Offset   := 0;
         Encode (I1, B);
         B (40) := U8 (Raw / 2 ** 24 mod 256);
         B (41) := U8 (Raw / 2 ** 16 mod 256);
         B (42) := U8 (Raw / 2 ** 8 mod 256);
         B (43) := U8 (Raw mod 256);
         Parse (B, I2, Ok);
         Check (What, Ok = Expect_Ok);
      end Forge_Off;
   begin
      Forge_Off (0, True, "offset 0 ok");
      Forge_Off (U32 (Seg_Size - Page_Size), True, "last page ok");
      Forge_Off (U32 (Seg_Size), False, "one past the end refused");
      Forge_Off (16#FFFF_FFFF#, False, "0xFFFFFFFF refused");
      Forge_Off (8193, False, "unaligned refused");
      Forge_Off (1, False, "unaligned 1 refused");
   end;

   ---------------------------------------------------------------------------
   Put_Line ("== segment reassembly: complete means COMPLETE ==");
   declare
      use Wal_Segment;
      T        : Table;
      S        : Slot_Range;
      Ev       : Boolean;
      Is_New   : Boolean;
      Complete : Boolean;
      Nm       : constant Wal_Stream.Seg_Name := N24 (Seg_Name_Str);
   begin
      Init (T);
      Acquire (T, Nm, Seg_Name_Str'Length, S, Ev);
      Check ("acquired", not Ev);

      for P in Wal_Stream.Page_No loop
         if P /= 1234 then
            Mark (T, S, P, Is_New, Complete);
            Check ("fresh page", Is_New);
         end if;
      end loop;
      Check ("2047/2048 is NOT complete", not Complete);

      Mark (T, S, 7, Is_New, Complete);
      Check ("duplicate detected", not Is_New);
      Check ("duplicate did not complete it", not Complete);

      Mark (T, S, 1234, Is_New, Complete);
      Check ("last page fresh", Is_New);
      Check ("2048/2048 IS complete", Complete);
   end;

   ---------------------------------------------------------------------------
   Put_Line ("== segment reassembly: session restart discards in-flight ==");
   declare
      use Wal_Segment;
      T        : Table;
      S        : Slot_Range;
      Ev, Chg  : Boolean;
      Is_New, Complete : Boolean;
      Nm       : constant Wal_Stream.Seg_Name := N24 (Seg_Name_Str);
   begin
      Init (T);
      Note_Session (T, 16#AAAA#, Chg);
      Check ("first session is not a change", not Chg);

      Acquire (T, Nm, Seg_Name_Str'Length, S, Ev);
      Mark (T, S, 0, Is_New, Complete);

      Note_Session (T, 16#AAAA#, Chg);
      Check ("same session, no change", not Chg);
      Check ("slot survives", Find (T, Nm, Seg_Name_Str'Length) /= 0);

      Note_Session (T, 16#BBBB#, Chg);
      Check ("restart detected", Chg);
      Check ("in-flight discarded", Find (T, Nm, Seg_Name_Str'Length) = 0);
   end;

   ---------------------------------------------------------------------------
   Put_Line ("== AEAD chunk: seal/open round-trip + position binding ==");
   declare
      use Wal_Sealed;
      Key   : constant Key_Bytes := (others => 7);
      Plain : Chunk_Buf := (others => 0);
      P2    : Chunk_Buf;
      Blob  : Blob_Buf;
      BLen  : Blob_Len_T;
      PLen  : Chunk_Len_T;
      FSeq  : U32;
      Ok    : Boolean;
      N     : constant := 4000;
   begin
      for I in 1 .. N loop
         Plain (I) := U8 (I mod 256);
      end loop;

      Seal_Chunk (Plain, N, Key, 16#CAFE#, 77, 3, Blob, BLen);
      Check ("blob length", BLen = N + Overhead);

      --  Correct key, correct position: opens, plaintext matches, seq recovered.
      Open_Chunk (Blob, BLen, Key, 3, P2, PLen, FSeq, Ok);
      Check ("opens at right position", Ok);
      Check ("plaintext round-trips", PLen = N
             and then (for all I in 1 .. N => P2 (I) = Plain (I)));
      Check ("file-seq recovered", FSeq = 77);

      --  Same authentic blob, WRONG position: refused (the splice defence).
      Open_Chunk (Blob, BLen, Key, 4, P2, PLen, FSeq, Ok);
      Check ("authentic chunk at wrong position is refused", not Ok);

      --  Wrong key: tag fails.
      declare
         Bad_Key : constant Key_Bytes := (others => 9);
      begin
         Open_Chunk (Blob, BLen, Bad_Key, 3, P2, PLen, FSeq, Ok);
         Check ("wrong key is refused", not Ok);
      end;

      --  Tampered ciphertext: tag fails.
      Blob (Blob'First + Overhead + 1) := Blob (Blob'First + Overhead + 1) xor 1;
      Open_Chunk (Blob, BLen, Key, 3, P2, PLen, FSeq, Ok);
      Check ("tampered ciphertext is refused", not Ok);
   end;

   ---------------------------------------------------------------------------
   Put_Line ("== Reed-Solomon relay: protect -> lose parity -> recover ==");
   declare
      use Relay;
      Msg     : Msg_Bytes := (others => 0);
      Out_Msg : Msg_Bytes;
      Out_Len : Msg_Byte_Count;
      Pkts    : Packet_Array;
      Lens    : Length_Array;
      N_Out   : Out_Count;
      Ok      : Boolean;
      C       : Collector;
      Produced : Boolean;
      Msg_Len : constant := 5000;   --  spans several RS fragments
   begin
      for I in 1 .. Msg_Len loop
         Msg (I) := U8 ((I * 31) mod 256);
      end loop;

      Protect (Msg, Msg_Len, Stream_Id => 42, Msg_Seq => 1, M_Parity => 3,
               Pkts => Pkts, Lens => Lens, N_Out => N_Out, Ok => Ok);
      Check ("protect ok", Ok and then N_Out >= 1);

      --  Feed every fragment EXCEPT the first three (simulate loss up to M).
      Init (C);
      Produced := False;
      Out_Len  := 0;
      for I in 4 .. N_Out loop
         Offer (C, Pkts (I), Lens (I), Produced, Out_Msg, Out_Len);
         exit when Produced;
      end loop;

      Check ("recovered despite loss", Produced);
      Check ("recovered bytes exact",
             Out_Len = Msg_Len
             and then (for all I in 1 .. Msg_Len => Out_Msg (I) = Msg (I)));
   end;

   ---------------------------------------------------------------------------
   Put_Line ("== LT fountain: encode a symbol, decoder accepts it ==");
   --  A full K=7375 decode is validated in gnat-lt-pro's own suite; here we
   --  exercise the encode path and the decoder's Add_Packet so both units are
   --  covered, on the heap (a K-symbol source is ~10 MiB).
   declare
      type Src_Ptr   is access Lt_Types.Symbol_Array;
      type State_Ptr is access Lt_Decoder_Std.State;
      procedure Free is new Ada.Unchecked_Deallocation
        (Lt_Types.Symbol_Array, Src_Ptr);
      procedure Free is new Ada.Unchecked_Deallocation
        (Lt_Decoder_Std.State, State_Ptr);

      Src : Src_Ptr   := new Lt_Types.Symbol_Array (0 .. Lt_Types.K - 1);
      St  : State_Ptr := new Lt_Decoder_Std.State;
      Deg : Lt_Types.Degree_Range;
      Ids : Lt_Types.Id_Array (1 .. Lt_Types.K);
      Cod : Lt_Types.Symbol;
      G   : Lt_Rng.Generator := Lt_Rng.Seeded (16#1234_5678_9ABC_DEF0#);
      Sd  : Lt_Rng.U64;
      Ok  : Boolean;
   begin
      Src.all := (others => Lt_Types.Zero_Symbol);
      Src.all (0) (0) := 42;

      Lt_Decoder_Std.Reset (St.all);
      for I in 1 .. 8 loop
         Lt_Rng.Next (G, Sd);
         Lt_Encoder.Encode_Symbol (Src.all, Sd, Deg, Ids, Cod);
         Lt_Decoder_Std.Add_Packet (St.all, Deg, Ids, Cod, Ok);
         Check ("LT packet accepted", Ok);
      end loop;
      Check ("decoder holds packets", Lt_Decoder_Std.Packet_Count (St.all) = 8);

      Free (Src);
      Free (St);
   end;

   ---------------------------------------------------------------------------
   New_Line;
   if Failures = 0 then
      Put_Line (">>> CORE SANITY PASSED");
   else
      Put_Line (">>> CORE SANITY FAILED:" & Failures'Image & " check(s)");
   end if;
end Test_Core;
