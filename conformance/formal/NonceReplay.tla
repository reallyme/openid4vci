\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

---------------------------- MODULE NonceReplay ----------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Requests, Grants, Capacity

\* Each nonce denotes a distinct identifier with a fixed authenticated expiry.
Nonces == 1..3
ExpiresAt(nonce) == nonce
Times == 0..3

Attempts == [nonce : Nonces, grant : Grants, authentic : BOOLEAN]
Outcomes == {"pending", "accepted", "invalid", "full"}
Results == [outcome : Outcomes, at : Times]

VARIABLES now, attempts, results, retained
vars == <<now, attempts, results, retained>>

Init ==
    /\ now = 0
    /\ attempts \in [Requests -> Attempts]
    /\ results = [request \in Requests |-> [outcome |-> "pending", at |-> 0]]
    /\ retained = {}

\* This action is the linearization point for lookup and insertion. The grant
\* is carried by each caller, while the replay key is issuer-wide.
Consume(request) ==
    LET attempt == attempts[request]
        outcome ==
            IF ~attempt.authentic \/ ExpiresAt(attempt.nonce) <= now
                \/ attempt.nonce \in retained
            THEN "invalid"
            ELSE IF Cardinality(retained) >= Capacity THEN "full"
            ELSE "accepted"
    IN /\ results[request].outcome = "pending"
       /\ results' = [results EXCEPT ![request] = [outcome |-> outcome, at |-> now]]
       /\ retained' = IF outcome = "accepted" THEN retained \cup {attempt.nonce}
                      ELSE retained
       /\ UNCHANGED <<now, attempts>>

\* The implementation prunes lazily. Retained represents its live entries.
AdvanceTime ==
    /\ now < 3
    /\ now' = now + 1
    /\ retained' = {nonce \in retained : ExpiresAt(nonce) > now'}
    /\ UNCHANGED <<attempts, results>>

Complete ==
    /\ now = 3
    /\ \A request \in Requests : results[request].outcome # "pending"
    /\ UNCHANGED vars

Next == (\E request \in Requests : Consume(request)) \/ AdvanceTime \/ Complete
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ now \in Times
    /\ attempts \in [Requests -> Attempts]
    /\ results \in [Requests -> Results]
    /\ retained \subseteq Nonces

Accepted == {request \in Requests : results[request].outcome = "accepted"}

NonceIsSingleUse ==
    \A first, second \in Accepted :
        attempts[first].nonce = attempts[second].nonce => first = second

AcceptedNoncesAreFreshAndAuthentic ==
    \A request \in Accepted :
        /\ attempts[request].authentic
        /\ results[request].at < ExpiresAt(attempts[request].nonce)

ReplayStateMatchesLiveAdmissions ==
    retained = {attempts[request].nonce :
        request \in {r \in Accepted : ExpiresAt(attempts[r].nonce) > now}}

CapacityBound == Cardinality(retained) <= Capacity

=============================================================================
