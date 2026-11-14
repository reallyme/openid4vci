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
ServiceStates == {"running", "stopped", "restarted"}

VARIABLES now, transaction, inputs, state, claimTime, responseKey, service, transactionAtStop
vars == <<now, transaction, inputs, state, claimTime, responseKey, service, transactionAtStop>>

Init ==
    /\ now = 0
    /\ transaction = "pending"
    /\ inputs \in [Polls -> PollInputs]
    /\ state = [poll \in Polls |-> "new"]
    /\ claimTime = [poll \in Polls |-> Expiry]
    /\ responseKey = [poll \in Polls |-> NoKey]
    /\ service = "running"
    /\ transactionAtStop = "not-stopped"

\* Authorization and response-encryption validation precede store access.
Validate(poll) ==
    /\ service # "stopped"
    /\ state[poll] = "new"
    /\ state' = [state EXCEPT ![poll] =
          IF inputs[poll].grant = Owner /\ inputs[poll].valid
          THEN "validated" ELSE "rejected"]
    /\ UNCHANGED <<now, transaction, inputs, claimTime, responseKey, service, transactionAtStop>>

Ready ==
    /\ service # "stopped"
    /\ now < Expiry
    /\ transaction = "pending"
    /\ transaction' = "ready"
    /\ UNCHANGED <<now, inputs, state, claimTime, responseKey, service, transactionAtStop>>

\* A pending poll leaves the record available. The claim of a ready record
\* checks expiry and consumes the record in the same atomic transition.
Resolve(poll) ==
    /\ service # "stopped"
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
    /\ UNCHANGED <<now, inputs, responseKey, service, transactionAtStop>>

\* A response can fail after an atomic take. The model allows loss at this
\* boundary and keeps the transaction consumed across retry or restart.
Finish(poll, deliver) ==
    /\ service # "stopped"
    /\ state[poll] = "claimed"
    /\ state' = [state EXCEPT ![poll] = IF deliver THEN "delivered" ELSE "lost"]
    /\ responseKey' = IF deliver
                      THEN [responseKey EXCEPT ![poll] = inputs[poll].key] ELSE responseKey
    /\ UNCHANGED <<now, transaction, inputs, claimTime, service, transactionAtStop>>

\* Stop loses in-flight work. The durable record and its absolute deadline
\* remain independent of the process, so a restart cannot undo a claim or
\* renew the time left to claim.
Stop ==
    /\ service = "running"
    /\ service' = "stopped"
    /\ transactionAtStop' = transaction
    /\ state' = [poll \in Polls |->
           CASE state[poll] = "validated" -> "rejected"
             [] state[poll] = "claimed" -> "lost"
             [] OTHER -> state[poll]]
    /\ UNCHANGED <<now, transaction, inputs, claimTime, responseKey>>

Restart ==
    /\ service = "stopped"
    /\ service' = "restarted"
    /\ UNCHANGED <<now, transaction, inputs, state, claimTime, responseKey, transactionAtStop>>

AdvanceTime ==
    /\ now < Expiry
    /\ now' = now + 1
    /\ UNCHANGED <<transaction, inputs, state, claimTime, responseKey, service, transactionAtStop>>

Terminal ==
    /\ now = Expiry
    /\ \A poll \in Polls : state[poll] \in {"pending", "rejected", "lost", "delivered"}
    /\ UNCHANGED vars

Next == Ready \/ AdvanceTime \/ Stop \/ Restart \/ Terminal
        \/ \E poll \in Polls : Validate(poll) \/ Resolve(poll)
                              \/ Finish(poll, TRUE) \/ Finish(poll, FALSE)
Spec == Init /\ [][Next]_vars

\* The model clock represents absolute time, including while a replica is
\* stopped. Restart must never extend the lifetime by resetting this clock.
MonotonicTime == now' >= now
AbsoluteTimeDoesNotRollBack == [][MonotonicTime]_vars

TypeOK ==
    /\ now \in Times
    /\ transaction \in {"pending", "ready", "consumed"}
    /\ inputs \in [Polls -> PollInputs]
    /\ state \in [Polls -> PollStates]
    /\ claimTime \in [Polls -> Times]
    /\ responseKey \in [Polls -> Keys \cup {NoKey}]
    /\ service \in ServiceStates
    /\ transactionAtStop \in {"not-stopped", "pending", "ready", "consumed"}

Claims == {poll \in Polls : state[poll] \in {"claimed", "lost", "delivered"}}

OneClaim ==
    /\ Cardinality(Claims) <= 1
    /\ (transaction = "consumed") <=> (Claims # {})

ClaimBindsRequesterAndExpiry ==
    \A poll \in Claims :
        /\ inputs[poll].grant = Owner
        /\ inputs[poll].valid
        /\ claimTime[poll] < Expiry

RestartPreservesTransaction ==
    /\ (service = "running") <=> (transactionAtStop = "not-stopped")
    /\ service = "stopped" => transaction = transactionAtStop
    /\ transactionAtStop = "consumed" => transaction = "consumed"
    /\ transactionAtStop = "ready" => transaction \in {"ready", "consumed"}

CurrentPollEncryptionKey ==
    \A poll \in Polls : responseKey[poll] =
        IF state[poll] = "delivered" THEN inputs[poll].key ELSE NoKey

=============================================================================
