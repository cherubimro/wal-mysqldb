--  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
--  one-way binlog mirror over a data diode.
--  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
--  SPDX-License-Identifier: AGPL-3.0-or-later

package body Wal_Segment with SPARK_Mode => On is

   procedure Init (T : out Table) is
   begin
      T := (Slots   => (others => (In_Use   => False,
                                   Name     => (others => 0),
                                   Name_Len => 0,
                                   Pages    => (others => False),
                                   Count    => 0)),
            Session => 0,
            Started => False);
   end Init;

   ----------------------------------------------------------------------------

   function Find
     (T : Table; N : Seg_Name; Len : Wal_Stream.Name_Len_T) return Slot_Or_None
   is
   begin
      for I in Slot_Range loop
         if Same_Name (T.Slots (I), N, Len) then
            return I;
         end if;
         pragma Loop_Invariant
           (for all J in 1 .. I => not Same_Name (T.Slots (J), N, Len));
      end loop;
      return 0;
   end Find;

   ----------------------------------------------------------------------------

   procedure Acquire
     (T       : in out Table;
      N       : Seg_Name;
      Len     : Wal_Stream.Name_Len_T;
      S       : out Slot_Range;
      Evicted : out Boolean)
   is
      Existing : constant Slot_Or_None := Find (T, N, Len);
      Victim   : Slot_Range := Slot_Range'First;
      Fewest   : Page_Count := Page_Count'Last;
      Free     : Slot_Or_None := 0;
   begin
      Evicted := False;

      if Existing /= 0 then
         S := Existing;
         return;
      end if;

      --  Prefer a free slot; otherwise evict the least-complete one.  On a
      --  one-way link the laggard is the one least likely to ever finish.
      for I in Slot_Range loop
         if not T.Slots (I).In_Use then
            Free := I;
            exit;
         end if;
         if T.Slots (I).Count <= Fewest then
            Fewest := T.Slots (I).Count;
            Victim := I;
         end if;
         pragma Loop_Invariant (Free = 0);
      end loop;

      if Free /= 0 then
         S := Free;
      else
         S := Victim;
         Evicted := True;
      end if;

      T.Slots (S) := (In_Use   => True,
                      Name     => (others => 0),
                      Name_Len => Len,
                      Pages    => (others => False),
                      Count    => 0);

      for I in 1 .. Len loop
         T.Slots (S).Name (I) := N (I);
         pragma Loop_Invariant
           (for all J in 1 .. I => T.Slots (S).Name (J) = N (J));
         pragma Loop_Invariant (T.Slots (S).In_Use);
         pragma Loop_Invariant (T.Slots (S).Name_Len = Len);
      end loop;
   end Acquire;

   ----------------------------------------------------------------------------

   procedure Mark
     (T        : in out Table;
      S        : Slot_Range;
      P        : Page_No;
      Is_New   : out Boolean;
      Complete : out Boolean)
   is
   begin
      Is_New := not T.Slots (S).Pages (P);

      if Is_New then
         T.Slots (S).Pages (P) := True;
         --  Count is a progress hint.  It is bounded by construction (one
         --  increment per never-before-seen page, of which there are at most
         --  Pages_Per_Seg), so it cannot run past its subtype -- but nothing
         --  downstream is allowed to conclude "complete" from it.
         if T.Slots (S).Count < Page_Count'Last then
            T.Slots (S).Count := T.Slots (S).Count + 1;
         end if;
      end if;

      Complete := Is_Complete (T.Slots (S));
   end Mark;

   ----------------------------------------------------------------------------

   procedure Release (T : in out Table; S : Slot_Range) is
   begin
      T.Slots (S) := (In_Use   => False,
                      Name     => (others => 0),
                      Name_Len => 0,
                      Pages    => (others => False),
                      Count    => 0);
   end Release;

   ----------------------------------------------------------------------------

   procedure Note_Session
     (T       : in out Table;
      Session : U32;
      Changed : out Boolean)
   is
   begin
      if not T.Started then
         T.Started := True;
         T.Session := Session;
         Changed   := False;
         return;
      end if;

      Changed := (Session /= T.Session);
      if Changed then
         T.Session := Session;
         for I in Slot_Range loop
            Release (T, I);
            pragma Loop_Invariant (for all J in 1 .. I => not T.Slots (J).In_Use);
         end loop;
      end if;
   end Note_Session;

end Wal_Segment;
