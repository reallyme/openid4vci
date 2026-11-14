\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

------------------------- MODULE DeferredIssuance -------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Polls, Owner, OtherGrant

ASSUME /\ Polls # {}
       /\ Owner # OtherGrant

Times == 0..2
Expiry == 2
Keys == {"key-a", "key-b"}
PollInputs == [grant : {Owner, OtherGrant}, key : Keys, valid : BOOLEAN]
PollStates == {"new", "validated", "pending", "rejected", "claimed", "lost", "delivered"}
NoKey == "no-key"

VARIABLES now, transaction, inputs, state, claimTime, responseKey
vars == <<now, transaction, inputs, state, claimTime, responseKey>>

Init ==
    /\ now = 0
    /\ transaction = "pending"
    /\ inputs \in [Polls -> PollInputs]
    /\ state = [poll \in Polls |-> "new"]
    /\ claimTime = [poll \in Polls |-> Expiry]
    /\ responseKey = [poll \in Polls |-> NoKey]

\* Authorization and response-encryption validation precede store access.
Validate(poll) ==
    /\ state[poll] = "new"
    /\ state' = [state EXCEPT ![poll] =
          IF inputs[poll].grant = Owner /\ inputs[poll].valid
          THEN "validated" ELSE "rejected"]
    /\ UNCHANGED <<now, transaction, inputs, claimTime, responseKey>>

Ready ==
    /\ now < Expiry
    /\ transaction = "pending"
    /\ transaction' = "ready"
    /\ UNCHANGED <<now, inputs, state, claimTime, responseKey>>

\* A pending poll leaves the record available. The claim of a ready record
\* checks expiry and consumes the record in the same atomic transition.
Resolve(poll) ==
    /\ state[poll] = "validated"
    /\ LET outcome ==
              IF now >= Expiry THEN "rejected"
              ELSE CASE transaction = "pending" -> "pending"
                     [] transaction = "ready" -> "claimed"
                     [] OTHER -> "rejected"
       IN /\ state' = [state EXCEPT ![poll] = outcome]
          /\ transaction' = IF outcome = "claimed" THEN "consumed" ELSE transaction
          /\ claimTime' = IF outcome = "claimed"
                          THEN [claimTime EXCEPT ![poll] = now] ELSE claimTime
    /\ UNCHANGED <<now, inputs, responseKey>>

\* A response can fail after an atomic take. The model allows loss at this
\* boundary and keeps the transaction consumed across retry or restart.
Finish(poll, deliver) ==
    /\ state[poll] = "claimed"
    /\ state' = [state EXCEPT ![poll] = IF deliver THEN "delivered" ELSE "lost"]
    /\ responseKey' = IF deliver
                      THEN [responseKey EXCEPT ![poll] = inputs[poll].key] ELSE responseKey
    /\ UNCHANGED <<now, transaction, inputs, claimTime>>

AdvanceTime ==
    /\ now < Expiry
    /\ now' = now + 1
    /\ UNCHANGED <<transaction, inputs, state, claimTime, responseKey>>

Terminal ==
    /\ now = Expiry
    /\ \A poll \in Polls : state[poll] \in {"pending", "rejected", "lost", "delivered"}
    /\ UNCHANGED vars

Next == Ready \/ AdvanceTime \/ Terminal
        \/ \E poll \in Polls : Validate(poll) \/ Resolve(poll)
                              \/ Finish(poll, TRUE) \/ Finish(poll, FALSE)
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ now \in Times
    /\ transaction \in {"pending", "ready", "consumed"}
    /\ inputs \in [Polls -> PollInputs]
    /\ state \in [Polls -> PollStates]
    /\ claimTime \in [Polls -> Times]
    /\ responseKey \in [Polls -> Keys \cup {NoKey}]

Claims == {poll \in Polls : state[poll] \in {"claimed", "lost", "delivered"}}

OneClaim ==
    /\ Cardinality(Claims) <= 1
    /\ (transaction = "consumed") <=> (Claims # {})

ClaimBindsRequesterAndExpiry ==
    \A poll \in Claims :
        /\ inputs[poll].grant = Owner
        /\ inputs[poll].valid
        /\ claimTime[poll] < Expiry

CurrentPollEncryptionKey ==
    \A poll \in Polls : responseKey[poll] =
        IF state[poll] = "delivered" THEN inputs[poll].key ELSE NoKey

=============================================================================
