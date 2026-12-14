\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

--------------------------- MODULE OAuthRedemption --------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS ParAttempts, CodeAttempts

ASSUME /\ ParAttempts # {}
       /\ CodeAttempts # {}

ParExpiry == 2
CodeLifetime == 2
LastTime == ParExpiry + CodeLifetime
Inputs == {"valid", "wrong-client", "wrong-instance", "wrong-verifier", "missing-verifier"}
ParRequests == {"preview", "allow", "deny", "wrong-client"}

VARIABLES now, parUsed, parState, parInput, codeState, codeDeadline, codeAvailable, codeInput
vars == <<now, parUsed, parState, parInput, codeState, codeDeadline, codeAvailable, codeInput>>

Init ==
    /\ now = 0
    /\ parUsed = FALSE
    /\ parState = [attempt \in ParAttempts |-> "new"]
    /\ parInput = [attempt \in ParAttempts |-> "preview"]
    /\ codeState = [attempt \in CodeAttempts |-> "new"]
    /\ codeDeadline = 0
    /\ codeAvailable = FALSE
    /\ codeInput = [attempt \in CodeAttempts |-> "missing-verifier"]

\* Two requests can be in flight before either reaches the atomic store step.
StartPar(attempt, request) ==
    /\ parState[attempt] = "new"
    /\ parState' = [parState EXCEPT ![attempt] = "in-flight"]
    /\ parInput' = [parInput EXCEPT ![attempt] = request]
    /\ UNCHANGED <<now, parUsed, codeState, codeDeadline, codeAvailable, codeInput>>

\* A preliminary browser visit leaves a usable PAR. Completion consumes it
\* for the bound client even if the user denies authorization.
RedeemPar(attempt) ==
    /\ parState[attempt] = "in-flight"
    /\ LET request == parInput[attempt]
           outcome == CASE request = "wrong-client" \/ now >= ParExpiry \/ parUsed -> "rejected"
                        [] request = "preview" -> "previewed"
                        [] request = "deny" -> "denied"
                        [] OTHER -> "claimed"
       IN /\ parState' = [parState EXCEPT ![attempt] = outcome]
          /\ parUsed' = (parUsed \/ (outcome \in {"claimed", "denied"}))
          /\ codeDeadline' = IF outcome = "claimed" THEN now + CodeLifetime ELSE codeDeadline
    /\ UNCHANGED <<now, parInput, codeState, codeAvailable, codeInput>>

\* Completion can fail after claiming a PAR. The claim must remain consumed.
FinishAuthorization(attempt, issue) ==
    /\ parState[attempt] = "claimed"
    /\ parState' = [parState EXCEPT ![attempt] = IF issue THEN "issued-code" ELSE "failed"]
    /\ codeAvailable' = IF issue THEN TRUE ELSE codeAvailable
    /\ UNCHANGED <<now, parUsed, parInput, codeState, codeDeadline, codeInput>>

StartCode(attempt, input) ==
    /\ codeState[attempt] = "new"
    /\ codeState' = [codeState EXCEPT ![attempt] = "in-flight"]
    /\ codeInput' = [codeInput EXCEPT ![attempt] = input]
    /\ UNCHANGED <<now, parUsed, parState, parInput, codeDeadline, codeAvailable>>

\* The store removes an expired code without giving the exchange a claim.
\* A missing verifier fails before the store is called.
TakeCode(attempt) ==
    /\ codeState[attempt] = "in-flight"
    /\ LET removed == codeAvailable /\ codeInput[attempt] # "missing-verifier"
           taken == removed /\ now < codeDeadline
       IN /\ codeState' = [codeState EXCEPT ![attempt] = IF taken THEN "taken" ELSE "rejected"]
          /\ codeAvailable' = (codeAvailable /\ ~removed)
    /\ UNCHANGED <<now, parUsed, parState, parInput, codeDeadline, codeInput>>

\* S256 and authenticated client binding are abstract input classifications.
\* A successful take is already bound to its time. Publication has its own
\* deadline, modeled in OAuthCodePublicationDeadline.
ValidateExchange(attempt) ==
    /\ codeState[attempt] = "taken"
    /\ LET allowed == codeInput[attempt] = "valid"
       IN codeState' = [codeState EXCEPT ![attempt] = IF allowed THEN "authorized" ELSE "failed"]
    /\ UNCHANGED <<now, parUsed, parState, parInput, codeDeadline, codeAvailable, codeInput>>

FinishExchange(attempt, issue) ==
    /\ codeState[attempt] = "authorized"
    /\ codeState' = [codeState EXCEPT ![attempt] = IF issue THEN "issued-token" ELSE "failed"]
    /\ UNCHANGED <<now, parUsed, parState, parInput, codeDeadline, codeAvailable, codeInput>>

AdvanceTime ==
    /\ now < LastTime
    /\ now' = now + 1
    /\ UNCHANGED <<parUsed, parState, parInput, codeState, codeDeadline, codeAvailable, codeInput>>

Terminal ==
    /\ now = LastTime
    /\ \A attempt \in ParAttempts : parState[attempt] \in {"previewed", "rejected", "denied", "issued-code", "failed"}
    /\ \A attempt \in CodeAttempts : codeState[attempt] \in {"rejected", "issued-token", "failed"}
    /\ UNCHANGED vars

Next == AdvanceTime \/ Terminal
        \/ (\E attempt \in ParAttempts : RedeemPar(attempt)
           \/ (\E request \in ParRequests : StartPar(attempt, request))
           \/ (\E issue \in BOOLEAN : FinishAuthorization(attempt, issue)))
        \/ (\E attempt \in CodeAttempts : TakeCode(attempt) \/ ValidateExchange(attempt)
           \/ (\E input \in Inputs : StartCode(attempt, input))
           \/ (\E issue \in BOOLEAN : FinishExchange(attempt, issue)))

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ now \in 0..LastTime
    /\ parUsed \in BOOLEAN
    /\ parState \in [ParAttempts -> {"new", "in-flight", "previewed", "rejected", "denied", "claimed", "issued-code", "failed"}]
    /\ parInput \in [ParAttempts -> ParRequests]
    /\ codeState \in [CodeAttempts -> {"new", "in-flight", "rejected", "taken", "authorized", "failed", "issued-token"}]
    /\ codeDeadline \in 0..LastTime
    /\ codeAvailable \in BOOLEAN
    /\ codeInput \in [CodeAttempts -> Inputs]

ParClaims == {attempt \in ParAttempts : parState[attempt] \in {"denied", "claimed", "issued-code", "failed"}}
CodeClaims == {attempt \in CodeAttempts : codeState[attempt] \in {"taken", "authorized", "issued-token", "failed"}}
CodesIssued == {attempt \in ParAttempts : parState[attempt] = "issued-code"}
TokensIssued == {attempt \in CodeAttempts : codeState[attempt] = "issued-token"}

SingleParRedemption == Cardinality(ParClaims) <= 1 /\ (parUsed <=> (ParClaims # {}))
SingleCodeRedemption ==
    /\ Cardinality(CodeClaims) <= 1
    /\ (CodeClaims # {} => (~codeAvailable /\ CodesIssued # {}))
    /\ (codeAvailable => CodesIssued # {})

ParRequiresBinding == \A attempt \in ParClaims : parInput[attempt] \in {"allow", "deny"}
TokenRequiresBinding == \A attempt \in TokensIssued : codeInput[attempt] = "valid"
ClaimsRespectExpiry ==
    [][ /\ (ParClaims' \ ParClaims # {} => now < ParExpiry)
        /\ (CodeClaims' \ CodeClaims # {} => now < codeDeadline) ]_vars

=============================================================================
