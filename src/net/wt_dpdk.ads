--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later
--
--  Wt_Dpdk -- optional DPDK kernel-bypass transport for the trusted shell.
--
--  The proven core never names a socket; which mechanism carries a packet is a
--  property of the shell alone (docs/ASSURANCE.md).  This is the poll-mode
--  alternative to GNAT.Sockets UDP: it moves each packet as a raw Ethernet
--  frame (EtherType 0x88B9), bypassing the kernel network stack.
--
--  A Frame is a fixed MTU-sized byte buffer, big enough for BOTH transports:
--    * archive : an Lt_Wire packet   (1472 bytes)
--    * streaming: a Diode_Wire packet (<= 1425 bytes)
--  so one binding serves both.  The two bodies -- the real one (WITH_DPDK=yes)
--  and a stub that refuses (default) -- share this spec; the gpr picks one.

with Wire_Types;

package Wt_Dpdk with SPARK_Mode => Off is

   Max_Frame : constant := 1472;   --  = Lt_Wire.Max_Buf_Len (the larger unit)
   subtype Frame_Index is Natural range 0 .. Max_Frame - 1;
   type Frame is array (Frame_Index) of Wire_Types.U8;

   Batch : constant := 64;         --  RX burst size (mirrors WT_BURST in the shim)
   type Frame_Array  is array (1 .. Batch) of aliased Frame;
   type Length_Array is array (1 .. Batch) of Integer;

   --  True in the real body, False in the stub -- so a default build can tell
   --  the user "built without DPDK support" instead of silently doing nothing.
   function Available return Boolean;

   procedure Init (Eal_Args : String; Ok : out Boolean);
   procedure Set_Dst (Mac : String; Ok : out Boolean);
   procedure Wait_Link (Timeout_Ms : Natural; Up : out Boolean);

   --  Poll one burst: up to Batch frames copied into Bufs, true lengths in Lens.
   procedure Rx_Burst
     (Bufs  : in out Frame_Array;
      Lens  : out Length_Array;
      Count : out Natural);

   procedure Tx (Buf : Frame; Len : Natural);
   procedure Fini;

end Wt_Dpdk;
