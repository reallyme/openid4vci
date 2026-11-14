\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

----------------------- MODULE OAuthReplayRevocation ------------------------
EXTENDS FiniteSets

CONSTANT Codes

ASSUME Codes # {}

Original == "original"
Refreshed == "refreshed"
AccessTokens == Codes \X {Original, Refreshed}
ExchangePhases == {"available", "taken", "prepared", "published", "responded", "failed"}
RefreshPhases == {"idle", "in-flight", "finished"}

VARIABLES exchange, refresh, activeAccess, activeRefresh, replayed, revoked
vars == <<exchange, refresh, activeAccess, activeRefresh, replayed, revoked>>

Init ==
    /\ exchange = [code \in Codes |-> "available"]
    /\ refresh = [code \in Codes |-> "idle"]
    /\ activeAccess = {}
    /\ activeRefresh = {}
    /\ replayed = {}
    /\ revoked = {}

TakeCode(code) ==
    /\ exchange[code] = "available"
    /\ exchange' = [exchange EXCEPT ![code] = "taken"]
    /\ UNCHANGED <<refresh, activeAccess, activeRefresh, replayed, revoked>>

\* Candidate tokens can be prepared outside the store transaction. Preparation
\* grants no authority to publish them after a replay has revoked the family.
PrepareExchange(code) ==
    /\ exchange[code] = "taken"
    /\ exchange' = [exchange EXCEPT ![code] = "prepared"]
    /\ UNCHANGED <<refresh, activeAccess, activeRefresh, replayed, revoked>>

PublishExchange(code) ==
    /\ exchange[code] = "prepared"
    /\ code \notin revoked
    /\ exchange' = [exchange EXCEPT ![code] = "published"]
    /\ activeAccess' = activeAccess \cup {<<code, Original>>}
    /\ activeRefresh' = activeRefresh \cup {code}
    /\ UNCHANGED <<refresh, replayed, revoked>>

FinishExchange(code) ==
    /\ exchange[code] = "published"
    /\ exchange' = [exchange EXCEPT ![code] = "responded"]
    /\ UNCHANGED <<refresh, activeAccess, activeRefresh, replayed, revoked>>

AbandonExchange(code) ==
    /\ exchange[code] \in {"taken", "prepared"}
    /\ exchange' = [exchange EXCEPT ![code] = "failed"]
    /\ UNCHANGED <<refresh, activeAccess, activeRefresh, replayed, revoked>>

StartRefresh(code) ==
    /\ refresh[code] = "idle"
    /\ code \in activeRefresh
    /\ refresh' = [refresh EXCEPT ![code] = "in-flight"]
    /\ UNCHANGED <<exchange, activeAccess, activeRefresh, replayed, revoked>>

\* A valid refresh token at request start cannot authorize a later publication
\* if a concurrent replay revoked the code family in the meantime.
FinishRefresh(code) ==
    /\ refresh[code] = "in-flight"
    /\ refresh' = [refresh EXCEPT ![code] = "finished"]
    /\ activeAccess' = IF code \in revoked THEN activeAccess
                       ELSE activeAccess \cup {<<code, Refreshed>>}
    /\ UNCHANGED <<exchange, activeRefresh, replayed, revoked>>

\* Only a recognized replay of a taken code reaches this action. The rejection
\* and revocation share one store transition, including when no token exists yet.
RejectReplay(code) ==
    /\ exchange[code] # "available"
    /\ replayed' = replayed \cup {code}
    /\ revoked' = revoked \cup {code}
    /\ activeAccess' = activeAccess \ ({code} \X {Original, Refreshed})
    /\ activeRefresh' = activeRefresh \ {code}
    /\ UNCHANGED <<exchange, refresh>>

Next == \E code \in Codes :
    \/ TakeCode(code)
    \/ PrepareExchange(code)
    \/ PublishExchange(code)
    \/ FinishExchange(code)
    \/ AbandonExchange(code)
    \/ StartRefresh(code)
    \/ FinishRefresh(code)
    \/ RejectReplay(code)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ exchange \in [Codes -> ExchangePhases]
    /\ refresh \in [Codes -> RefreshPhases]
    /\ activeAccess \subseteq AccessTokens
    /\ activeRefresh \subseteq Codes
    /\ replayed \subseteq Codes
    /\ revoked \subseteq Codes

EveryReplayRevokes == replayed = revoked

ReplayedCodesHaveNoUsableTokens ==
    /\ activeAccess \cap (replayed \X {Original, Refreshed}) = {}
    /\ activeRefresh \cap replayed = {}

RevocationPersists == [][revoked \subseteq revoked']_vars

\* Each rejection leaves other families unchanged, including on repeated
\* replays when this code's tokens have already been removed.
ReplayAffectsOnlyItsFamily ==
    [][\A code \in Codes : RejectReplay(code) =>
          /\ (activeAccess' \cap ((Codes \ {code}) \X {Original, Refreshed}))
               = (activeAccess \cap ((Codes \ {code}) \X {Original, Refreshed}))
          /\ (activeRefresh' \ {code}) = (activeRefresh \ {code})]_vars

=============================================================================
