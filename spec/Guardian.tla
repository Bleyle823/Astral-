---------------------------- MODULE Guardian ----------------------------
(***************************************************************************)
(* Astral guardian, mirroring contracts/guardian. Four modes. Migration    *)
(* needs two distinct attesters, a tier-4 practical downgrade, and the     *)
(* cooldown. ALERT is sticky until an authorized council reset.            *)
(***************************************************************************)
EXTENDS Naturals

CONSTANT Cooldown

Modes == {"NORMAL", "AGGREGATING", "MIGRATING", "ALERT"}

VARIABLES mode, sinceMig, lastGap, attesters, topTier
vars == << mode, sinceMig, lastGap, attesters, topTier >>

Min(a, b) == IF a < b THEN a ELSE b
tick(sm)  == Min(sm + 1, Cooldown)
CanMigrate == /\ sinceMig >= Cooldown
              /\ attesters >= 2
              /\ topTier

TypeOK ==
    /\ mode \in Modes
    /\ sinceMig \in 0..Cooldown
    /\ lastGap \in 0..Cooldown
    /\ attesters \in 0..3
    /\ topTier \in BOOLEAN

Init ==
    /\ mode = "NORMAL"
    /\ sinceMig = Cooldown
    /\ lastGap = Cooldown
    /\ attesters = 0
    /\ topTier = FALSE

Advance(next) ==
    /\ mode' = next
    /\ sinceMig' = tick(sinceMig)
    /\ lastGap' = lastGap
    /\ UNCHANGED << attesters, topTier >>

AlertReset == mode = "ALERT" /\ Advance("NORMAL")
AlertHold  == mode = "ALERT" /\ Advance("ALERT")
Fail       == mode # "ALERT" /\ Advance("ALERT")
AddAttest  == mode # "ALERT" /\ attesters < 3
              /\ attesters' = attesters + 1
              /\ topTier' = TRUE
              /\ UNCHANGED << mode, sinceMig, lastGap >>
Migrate    == mode # "ALERT" /\ CanMigrate
              /\ mode' = "MIGRATING" /\ sinceMig' = 0 /\ lastGap' = sinceMig
              /\ UNCHANGED << attesters, topTier >>
Route(g)   == mode # "ALERT" /\ ~CanMigrate
              /\ Advance(IF g THEN "AGGREGATING" ELSE "NORMAL")

Next ==
    \/ AlertReset
    \/ AlertHold
    \/ Fail
    \/ AddAttest
    \/ Migrate
    \/ \E g \in BOOLEAN : Route(g)

Spec == Init /\ [][Next]_vars /\ WF_vars(AlertReset)

NoThrash == lastGap >= Cooldown
NeedTwo  == (mode = "MIGRATING") => (attesters >= 2 /\ topTier)
Liveness == (mode = "ALERT") ~> (mode = "NORMAL")
=============================================================================
