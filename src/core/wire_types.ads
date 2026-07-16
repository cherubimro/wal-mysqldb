--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later
--
--  Wire_Types -- the one scalar vocabulary every on-the-wire byte agrees on.
--
--  Everything that crosses the diode -- an LT symbol, a GF(2^8) field element,
--  an envelope header field, a WAL page -- is one of these.  The byte type is
--  declared HERE (not aliased from Interfaces) so that a single `use
--  Wire_Types` brings its operators into view; Lt_Types.Byte and Gf256.Byte are
--  both subtypes of U8, which makes an LT symbol and a vector of field elements
--  literally the same bytes, with no marshalling where the two proven codecs
--  meet.
--
--  All are modular, so big-endian byte assembly never overflows and carries no
--  run-time check that could fail: the proof of the parsers reduces to index
--  safety.

package Wire_Types with SPARK_Mode => On, Pure is

   type U8  is mod 2 ** 8;
   type U16 is mod 2 ** 16;
   type U32 is mod 2 ** 32;
   type U64 is mod 2 ** 64;

   --  GNAT declares the shift intrinsics only for the Interfaces types, so a
   --  modular type declared here has none.  Import them, so byte assembly reads
   --  as shifts rather than as division by powers of two.  They are intrinsics,
   --  not bodies: nothing is trusted, and SPARK reasons about them exactly as it
   --  does about Interfaces'.
   function Shift_Left  (V : U16; N : Natural) return U16
     with Import, Convention => Intrinsic;
   function Shift_Right (V : U16; N : Natural) return U16
     with Import, Convention => Intrinsic;

   function Shift_Left  (V : U32; N : Natural) return U32
     with Import, Convention => Intrinsic;
   function Shift_Right (V : U32; N : Natural) return U32
     with Import, Convention => Intrinsic;

   function Shift_Left  (V : U64; N : Natural) return U64
     with Import, Convention => Intrinsic;
   function Shift_Right (V : U64; N : Natural) return U64
     with Import, Convention => Intrinsic;

end Wire_Types;
