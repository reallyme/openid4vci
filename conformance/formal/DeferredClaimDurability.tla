\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

---------------------- MODULE DeferredClaimDurability -----------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Polls, Owner, OtherGrant

ASSUME /\ Polls # {}
       /\ Owner # OtherGrant

NoClaim == "unclaimed"
Expiry == 2
LastGeneration == 2
PollInputs == [grant : {Owner, OtherGrant}, valid : BOOLEAN]
PollStates == {"new", "rejected", "staged", "acknowledged"}

VARIABLES now, generation, inputs, state, attemptGeneration, attemptTime,
          localClaim, durableClaim
vars == <<now, generation, inputs, state, attemptGeneration, attemptTime,
          localClaim, durableClaim>>

Init ==
    /\ now = 0
    /\ generation = 0
    /\ inputs \in [Polls -> PollInputs]
    /\ state = [poll \in Polls |-> "new"]
    /\ attemptGeneration = [poll \in Polls |-> 0]
    /\ attemptTime = [poll \in Polls |-> Expiry]
    /\ localClaim = NoClaim
    /\ durableClaim = NoClaim

\* A ready record is already durable. The new owner of the claim is chosen
\* atomically with the grant, validation, expiry and availability checks.
TryClaim(poll) ==
    /\ state[poll] = "new"
    /\ LET allowed == /\ inputs[poll].grant = Owner
                      /\ inputs[poll].valid
                      /\ now < Expiry
                      /\ localClaim = NoClaim
       IN /\ state' = [state EXCEPT ![poll] = IF allowed THEN "staged" ELSE "rejected"]
          /\ localClaim' = IF allowed THEN poll ELSE localClaim
          /\ attemptGeneration' = IF allowed THEN [attemptGeneration EXCEPT ![poll] = generation]
                                  ELSE attemptGeneration
          /\ attemptTime' = IF allowed THEN [attemptTime EXCEPT ![poll] = now] ELSE attemptTime
    /\ UNCHANGED <<now, generation, inputs, durableClaim>>

\* The store can confirm durability only for a claim in its current
\* generation. An implementation may combine staging and confirmation.
ConfirmDurable(poll) ==
    /\ state[poll] = "staged"
    /\ durableClaim = NoClaim
    /\ attemptGeneration[poll] = generation
    /\ localClaim = poll
    /\ durableClaim' = poll
    /\ UNCHANGED <<now, generation, inputs, state, attemptGeneration, attemptTime, localClaim>>

Acknowledge(poll) ==
    /\ state[poll] = "staged"
    /\ attemptGeneration[poll] = generation
    /\ durableClaim = poll
    /\ state' = [state EXCEPT ![poll] = "acknowledged"]
    /\ UNCHANGED <<now, generation, inputs, attemptGeneration, attemptTime, localClaim, durableClaim>>

\* The prior writer is fenced before the replacement accepts requests. A
\* replacement may lose staged work and must recover the durable claim.
\* Stale callbacks remain present so TLC can check that they cannot advance.
Recover(recoveredClaim) ==
    /\ generation < LastGeneration
    /\ recoveredClaim = durableClaim
    /\ generation' = generation + 1
    /\ localClaim' = recoveredClaim
    /\ durableClaim' = recoveredClaim
    /\ UNCHANGED <<now, inputs, state, attemptGeneration, attemptTime>>

AdvanceTime ==
    /\ now < Expiry
    /\ now' = now + 1
    /\ UNCHANGED <<generation, inputs, state, attemptGeneration, attemptTime, localClaim, durableClaim>>

Terminal ==
    /\ now = Expiry
    /\ generation = LastGeneration
    /\ \A poll \in Polls : state[poll] # "new"
    /\ UNCHANGED vars

Next == AdvanceTime \/ Terminal
        \/ \E recoveredClaim \in Polls \cup {NoClaim} : Recover(recoveredClaim)
        \/ \E poll \in Polls : TryClaim(poll) \/ ConfirmDurable(poll) \/ Acknowledge(poll)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ now \in 0..Expiry
    /\ generation \in 0..LastGeneration
    /\ inputs \in [Polls -> PollInputs]
    /\ state \in [Polls -> PollStates]
    /\ attemptGeneration \in [Polls -> 0..LastGeneration]
    /\ attemptTime \in [Polls -> 0..Expiry]
    /\ localClaim \in Polls \cup {NoClaim}
    /\ durableClaim \in Polls \cup {NoClaim}

Acks == {poll \in Polls : state[poll] = "acknowledged"}

AtMostOneAcknowledgment == Cardinality(Acks) <= 1

AcknowledgedClaimSurvivesRecovery ==
    \A poll \in Acks : durableClaim = poll /\ localClaim = poll

ClaimsRequireAuthorizedLivePoll ==
    \A poll \in {p \in Polls : state[p] \in {"staged", "acknowledged"}} :
        /\ inputs[poll].grant = Owner
        /\ inputs[poll].valid
        /\ attemptTime[poll] < Expiry

OnlyCurrentGenerationAcknowledges ==
    [][\A poll \in Acks' \ Acks : attemptGeneration[poll] = generation]_vars

DurableClaimDoesNotRollBack == [][durableClaim # NoClaim => durableClaim' = durableClaim]_vars
AbsoluteTimeDoesNotRollBack == [][now' >= now]_vars

=============================================================================
