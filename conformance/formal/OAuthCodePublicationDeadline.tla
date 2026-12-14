\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

--------------------- MODULE OAuthCodePublicationDeadline --------------------
EXTENDS Naturals

CONSTANTS Attempts, PublicationLifetime

ASSUME /\ Attempts # {}
       /\ PublicationLifetime \in Nat \ {0}

Horizon == 2 * PublicationLifetime + 1
Times == 0..Horizon
NoClaim == "unclaimed"
Unrecorded == Horizon + 1
RecordedTimes == 0..Unrecorded
Phases == {"new", "working", "ready", "rejected", "published"}

VARIABLES now, owner, phase, deadline, publishedAt, collectedAt
vars == <<now, owner, phase, deadline, publishedAt, collectedAt>>

Init ==
    /\ now = 0
    /\ owner = NoClaim
    /\ phase = [attempt \in Attempts |-> "new"]
    /\ deadline = [attempt \in Attempts |-> Unrecorded]
    /\ publishedAt = [attempt \in Attempts |-> Unrecorded]
    /\ collectedAt = [attempt \in Attempts |-> Unrecorded]

\* Each claim has a distinct identity. A replacement can occupy the same
\* storage slot while the previous exchange still holds its old claim.
Claim(attempt) ==
    /\ owner = NoClaim
    /\ phase[attempt] = "new"
    /\ now + PublicationLifetime <= Horizon
    /\ owner' = attempt
    /\ phase' = [phase EXCEPT ![attempt] = "working"]
    /\ deadline' = [deadline EXCEPT ![attempt] = now + PublicationLifetime]
    /\ UNCHANGED <<now, publishedAt, collectedAt>>

\* Work can finish even after expiry or collection. Its result confers no
\* publication authority until the commit rechecks the current claim.
Prepare(attempt) ==
    /\ phase[attempt] = "working"
    /\ phase' = [phase EXCEPT ![attempt] = "ready"]
    /\ UNCHANGED <<now, owner, deadline, publishedAt, collectedAt>>

CanPublish(attempt) ==
    /\ owner \in Attempts
    /\ owner = attempt
    /\ now < deadline[owner]

\* The clock and ownership checks are part of the publication transition.
\* A published pair moves out of the pending-claim slot to token retention.
Resolve(attempt) ==
    /\ phase[attempt] = "ready"
    /\ LET allowed == CanPublish(attempt)
       IN /\ phase' = [phase EXCEPT ![attempt] = IF allowed THEN "published" ELSE "rejected"]
          /\ owner' = IF allowed THEN NoClaim ELSE owner
          /\ publishedAt' = IF allowed THEN [publishedAt EXCEPT ![attempt] = now] ELSE publishedAt
    /\ UNCHANGED <<now, deadline, collectedAt>>

\* The worker's phase is deliberately unchanged. Cleanup cannot depend on
\* cancellation being noticed, completion, or the worker releasing its claim.
Collect ==
    /\ owner \in Attempts
    /\ now >= deadline[owner]
    /\ collectedAt' = [collectedAt EXCEPT ![owner] = now]
    /\ owner' = NoClaim
    /\ UNCHANGED <<now, phase, deadline, publishedAt>>

Tick ==
    /\ now' = IF now < Horizon THEN now + 1 ELSE now
    /\ UNCHANGED <<owner, phase, deadline, publishedAt, collectedAt>>

Next == Tick \/ Collect \/ (\E attempt \in Attempts : Claim(attempt) \/ Prepare(attempt) \/ Resolve(attempt))

Spec == Init /\ [][Next]_vars /\ WF_vars(Tick) /\ WF_vars(Collect)

TypeOK ==
    /\ now \in Times
    /\ owner \in Attempts \cup {NoClaim}
    /\ phase \in [Attempts -> Phases]
    /\ deadline \in [Attempts -> RecordedTimes]
    /\ publishedAt \in [Attempts -> RecordedTimes]
    /\ collectedAt \in [Attempts -> RecordedTimes]

PublishBeforeDeadline ==
    \A attempt \in Attempts : publishedAt[attempt] # Unrecorded =>
        /\ deadline[attempt] \in Times
        /\ publishedAt[attempt] < deadline[attempt]

CollectAtOrAfterDeadline ==
    \A attempt \in Attempts : collectedAt[attempt] # Unrecorded =>
        /\ deadline[attempt] \in Times
        /\ collectedAt[attempt] >= deadline[attempt]

CollectedClaimsNeverPublish ==
    \A attempt \in Attempts : collectedAt[attempt] # Unrecorded => publishedAt[attempt] = Unrecorded

ExpiredClaimIsCollectable ==
    \A attempt \in Attempts : (owner = attempt /\ now >= deadline[attempt]) => ENABLED Collect

OnlyCurrentClaimPublishes ==
    [][\A attempt \in Attempts : (publishedAt[attempt] = Unrecorded /\ publishedAt'[attempt] # Unrecorded)
        => owner = attempt]_vars

ClaimEventuallySettles ==
    \A attempt \in Attempts : (owner = attempt) ~>
        (publishedAt[attempt] # Unrecorded \/ collectedAt[attempt] # Unrecorded)

=============================================================================
