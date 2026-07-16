--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later
--
--  Wal_Segment -- reassembly of a 16 MiB binlog from 8 KiB pages, proven.
--
--  Streaming mode delivers pages out of order, duplicated, and with gaps.  This
--  tracks up to Max_Inflight segments at once (MariaDB can be writing the
--  tail of one while the standby still lacks pages of the previous), each with
--  a bitmap of the pages that have arrived.
--
--  THE property this exists to guarantee:
--
--      Is_Complete (S)  <=>  every one of the 2048 pages has been marked.
--
--  It is an expression function -- a quantifier over the bitmap -- so it is
--  true BY DEFINITION, not by an arithmetic argument about a counter that
--  could drift.  This matters more than it looks: the shell finalizes a
--  segment (renames it into the archive, where MariaDB will replay it) the
--  moment this says complete.  A counter that over-counted by one would hand
--  MariaDB a segment with a zero-filled hole in it -- a silently corrupt
--  mirror, replayed as if it were sound.  Recovery from that is a fresh base
--  backup, and you would not know you needed one.  So completeness is never
--  inferred from Count; Count exists only for progress reporting and eviction.
--
--  A SEGMENT_COMPLETE marker from the sender may also finalize a segment: that
--  path is the sender's word, not a proof, and the shell writes only the pages
--  it actually received (the rest of the file stays zero-filled).  MariaDB
--  detects the resulting bad WAL record and stops -- which is the safe failure,
--  not a corrupt one.  Prefer the bitmap.

with Wire_Types; use Wire_Types;
with Wal_Stream;

package Wal_Segment with SPARK_Mode => On is

   Max_Inflight : constant := 4;

   subtype Page_No  is Wal_Stream.Page_No;
   subtype Seg_Name is Wal_Stream.Seg_Name;

   subtype Slot_Range is Natural range 1 .. Max_Inflight;
   subtype Slot_Or_None is Natural range 0 .. Max_Inflight;   --  0 = none

   subtype Page_Count is Natural range 0 .. Wal_Stream.Pages_Per_Seg;

   type Bitmap is array (Page_No) of Boolean;

   type Slot is record
      In_Use   : Boolean                 := False;
      Name     : Seg_Name                := (others => 0);
      Name_Len : Wal_Stream.Name_Len_T   := 0;
      Pages    : Bitmap                  := (others => False);
      Count    : Page_Count              := 0;   --  progress only, never truth
   end record;

   type Slot_Array is array (Slot_Range) of Slot;

   type Table is record
      Slots   : Slot_Array;
      Session : U32 := 0;
      Started : Boolean := False;   --  has a session been seen at all?
   end record;

   --  Definitionally: complete iff every page is present.  Nothing else.
   function Is_Complete (S : Slot) return Boolean is
     (for all P in Page_No => S.Pages (P));

   function Same_Name
     (S : Slot; N : Seg_Name; Len : Wal_Stream.Name_Len_T) return Boolean
   is
     (S.In_Use
        and then S.Name_Len = Len
        and then (for all I in 1 .. Len => S.Name (I) = N (I)));

   procedure Init (T : out Table)
     with Post => (for all I in Slot_Range => not T.Slots (I).In_Use);

   --  Find the slot holding segment N, or 0.
   function Find
     (T : Table; N : Seg_Name; Len : Wal_Stream.Name_Len_T) return Slot_Or_None
     with Post => (if Find'Result /= 0 then Same_Name (T.Slots (Find'Result), N, Len));

   --  Get a slot for segment N, creating one if needed.  If every slot is busy,
   --  the one with the fewest pages is evicted (reported in Evicted, so the
   --  shell can log the loss rather than lose it silently) -- on a one-way link
   --  an incomplete segment is never going to be completed, and holding it
   --  forever would stall every later segment.
   procedure Acquire
     (T       : in out Table;
      N       : Seg_Name;
      Len     : Wal_Stream.Name_Len_T;
      S       : out Slot_Range;
      Evicted : out Boolean)
     with Pre  => Len >= 1,
          Post => T.Slots (S).In_Use and then Same_Name (T.Slots (S), N, Len);

   --  Record that page P of slot S arrived.  Is_New is False for a duplicate
   --  (the diode sends each page more than once by design, and the LT/RS layers
   --  may deliver a page twice), so the caller can distinguish a fresh page
   --  from a repeat without consulting the bitmap itself.
   procedure Mark
     (T        : in out Table;
      S        : Slot_Range;
      P        : Page_No;
      Is_New   : out Boolean;
      Complete : out Boolean)
     with Pre  => T.Slots (S).In_Use,
          Post => T.Slots (S).In_Use
                    and then T.Slots (S).Pages (P)             --  it IS marked
                    and then Complete = Is_Complete (T.Slots (S))
                    and then Same_Name (T.Slots (S),
                                        T.Slots (S).Name,
                                        T.Slots (S).Name_Len);

   --  Frees slot S and touches NO other slot -- the frame condition is what
   --  lets Note_Session's loop keep "every slot released so far stays released"
   --  as it walks the table.
   procedure Release (T : in out Table; S : Slot_Range)
     with Post => not T.Slots (S).In_Use
                    and then (for all J in Slot_Range =>
                                (if J /= S then T.Slots (J) = T.Slots'Old (J)));

   --  The sender restarted (new Session_Id).  Pages from before and after a
   --  restart must never be mixed into one segment: the sender may have rolled
   --  back to an earlier LSN, so an "offset 40960" from the new life is not the
   --  same bytes as from the old.  Changed tells the shell to finalize/discard
   --  what it holds.
   procedure Note_Session
     (T       : in out Table;
      Session : U32;
      Changed : out Boolean);

end Wal_Segment;
