\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

-------------------------- MODULE OAuthCodeRetention ------------------------
EXTENDS Naturals

CONSTANTS RefreshAttempts, AccessLifetime, RefreshLifetime

ASSUME /\ RefreshAttempts # {}
       /\ AccessLifetime \in Nat \ {0}
       /\ RefreshLifetime \in Nat \ {0}

Longer(a, b) == IF a >= b THEN a ELSE b
TickLeft(value) == IF value > 0 THEN value - 1 ELSE 0
MaxLifetime == Longer(AccessLifetime, RefreshLifetime)

OriginalAccess == <<"original", 0>>
FamilyRefresh == <<"refresh", 0>>
AccessFrom(attempt) == <<"refreshed", attempt>>
FamilyTokens == {OriginalAccess, FamilyRefresh}
                  \cup {AccessFrom(attempt) : attempt \in RefreshAttempts}

VARIABLES retained, revoked, original, refresh, retentionLeft, tokenLeft
vars == <<retained, revoked, original, refresh, retentionLeft, tokenLeft>>

\* The code has been taken, and the first exchange can still publish its pair.
Init ==
    /\ retained = TRUE
    /\ revoked = FALSE
    /\ original = "in-flight"
    /\ refresh = [attempt \in RefreshAttempts |-> "new"]
    /\ retentionLeft = 0
    /\ tokenLeft = [token \in FamilyTokens |-> 0]

\* These predicates ignore whether the store entry exists. The model retains
\* publication authority and token lifetimes as evidence after collection.
OriginalCanPublish == original = "in-flight" /\ ~revoked
RefreshCanPublish(attempt) ==
    /\ refresh[attempt] = "in-flight"
    /\ ~revoked
    /\ tokenLeft[FamilyRefresh] > 0
ExchangeCanPublish == OriginalCanPublish \/ (\E attempt \in RefreshAttempts : RefreshCanPublish(attempt))
FamilyHasExpired == \A token \in FamilyTokens : tokenLeft[token] = 0

PublishOriginal ==
    /\ retained
    /\ OriginalCanPublish
    /\ original' = "published"
    /\ tokenLeft' = [tokenLeft EXCEPT ![OriginalAccess] = AccessLifetime,
                                      ![FamilyRefresh] = RefreshLifetime]
    /\ retentionLeft' = MaxLifetime
    /\ UNCHANGED <<retained, revoked, refresh>>

AbandonOriginal ==
    /\ original = "in-flight"
    /\ original' = "abandoned"
    /\ UNCHANGED <<retained, revoked, refresh, retentionLeft, tokenLeft>>

StartRefresh(attempt) ==
    /\ retained
    /\ refresh[attempt] = "new"
    /\ ~revoked
    /\ tokenLeft[FamilyRefresh] > 0
    /\ refresh' = [refresh EXCEPT ![attempt] = "in-flight"]
    /\ UNCHANGED <<retained, revoked, original, retentionLeft, tokenLeft>>

\* Refresh keeps the existing refresh token and can extend the family's
\* retention beyond that token's expiry with a newly published access token.
PublishRefresh(attempt) ==
    /\ retained
    /\ RefreshCanPublish(attempt)
    /\ refresh' = [refresh EXCEPT ![attempt] = "finished"]
    /\ tokenLeft' = [tokenLeft EXCEPT ![AccessFrom(attempt)] = AccessLifetime]
    /\ retentionLeft' = Longer(retentionLeft, AccessLifetime)
    /\ UNCHANGED <<retained, revoked, original>>

AbandonRefresh(attempt) ==
    /\ refresh[attempt] = "in-flight"
    /\ refresh' = [refresh EXCEPT ![attempt] = "abandoned"]
    /\ UNCHANGED <<retained, revoked, original, retentionLeft, tokenLeft>>

\* Revocation permanently fences publishers and makes the tokens unusable.
\* Keep the issued tokens' natural deadlines for conservative retention.
Replay ==
    /\ retained
    /\ ~revoked
    /\ revoked' = TRUE
    /\ UNCHANGED <<retained, original, refresh, retentionLeft, tokenLeft>>

Tick ==
    /\ retentionLeft' = TickLeft(retentionLeft)
    /\ tokenLeft' = [token \in FamilyTokens |-> TickLeft(tokenLeft[token])]
    /\ UNCHANGED <<retained, revoked, original, refresh>>

\* Read the latest expiry and publication authority in the same transition
\* that forgets the code, under the same serialization as publication.
Collect ==
    /\ retained
    /\ retentionLeft = 0
    /\ ~ExchangeCanPublish
    /\ retained' = FALSE
    /\ UNCHANGED <<revoked, original, refresh, retentionLeft, tokenLeft>>

Next == PublishOriginal \/ AbandonOriginal \/ Replay \/ Tick \/ Collect
        \/ (\E attempt \in RefreshAttempts :
              StartRefresh(attempt) \/ PublishRefresh(attempt) \/ AbandonRefresh(attempt))

Spec == Init /\ [][Next]_vars /\ WF_vars(Collect)

TypeOK ==
    /\ retained \in BOOLEAN
    /\ revoked \in BOOLEAN
    /\ original \in {"in-flight", "published", "abandoned"}
    /\ refresh \in [RefreshAttempts -> {"new", "in-flight", "finished", "abandoned"}]
    /\ retentionLeft \in 0..MaxLifetime
    /\ tokenLeft \in [FamilyTokens -> 0..MaxLifetime]

RetentionCoversEveryToken == \A token \in FamilyTokens : retentionLeft >= tokenLeft[token]
CleanupWaitsForExpiry == ~retained => FamilyHasExpired
CleanupWaitsForPublishers == ~retained => ~ExchangeCanPublish

\* A continuously eligible record is eventually reclaimed if the cleanup
\* worker gets a turn. A stalled exchange may still require cancellation.
EligibleRecordEventuallyCollected == (retained /\ FamilyHasExpired /\ ~ExchangeCanPublish) ~> ~retained

=============================================================================
