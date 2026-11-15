\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

---------------------- MODULE OAuthRedemptionReplay -----------------------
EXTENDS OAuthRedemption, TraceOutput

VARIABLES scenario, cursor

Cases == {"code-at-expiry", "code-binding", "par-at-expiry", "par-denied", "successful-exchange"}
Tick == <<"tick", 0, "">>
CompletePar == <<<<"start-par", 1, "allow">>, <<"redeem-par", 1, "">>, <<"finish-par", 1, "">>>>

Schedule == CASE scenario = "code-at-expiry" -> CompletePar \o
        << <<"start-code", 1, "valid">>, Tick, Tick, <<"take-code", 1, "">>,
           <<"start-code", 2, "valid">>, <<"take-code", 2, "">> >>
    [] scenario = "code-binding" -> CompletePar \o
        << <<"start-code", 1, "wrong-verifier">>, <<"start-code", 2, "valid">>,
           <<"take-code", 1, "">>, <<"validate-code", 1, "">>, <<"take-code", 2, "">> >>
    [] scenario = "par-at-expiry" ->
        << <<"start-par", 1, "wrong-client">>, <<"redeem-par", 1, "">>,
           <<"start-par", 2, "allow">>, Tick, Tick, <<"redeem-par", 2, "">> >>
    [] scenario = "par-denied" ->
        << <<"start-par", 1, "deny">>, <<"start-par", 2, "allow">>,
           <<"redeem-par", 1, "">>, <<"redeem-par", 2, "">> >>
    [] OTHER ->
        << <<"start-par", 2, "preview">>, <<"redeem-par", 2, "">>, Tick >> \o CompletePar \o
        << <<"start-code", 1, "missing-verifier">>, <<"take-code", 1, "">>,
           <<"start-code", 2, "valid">>, Tick, <<"take-code", 2, "">>,
           <<"validate-code", 2, "">>, <<"finish-code", 2, "">> >>

ReplayInit == Init /\ scenario \in Cases /\ cursor = 1

Observe(operation, input, decision) ==
    ReplayRow(<<scenario, cursor, now', operation, input, decision, Flag(parUsed'),
                Flag(CodesIssued' # {}), Flag(codeAvailable'), ParExpiry, codeDeadline',
                Flag(TokensIssued' # {})>>)

\* The example's PAR completion and code exchange each compose adjacent
\* model actions at the same clock instant. Export the decisions they return.
ReplayStep ==
    /\ cursor <= Len(Schedule)
    /\ LET op == Schedule[cursor][1]
           attempt == Schedule[cursor][2]
           input == Schedule[cursor][3]
       IN /\ CASE op = "tick" -> AdvanceTime
               [] op = "start-par" -> StartPar(attempt, input)
               [] op = "redeem-par" -> RedeemPar(attempt)
               [] op = "finish-par" -> FinishAuthorization(attempt, TRUE)
               [] op = "start-code" -> StartCode(attempt, input)
               [] op = "take-code" -> TakeCode(attempt)
               [] op = "validate-code" -> ValidateExchange(attempt)
               [] op = "finish-code" -> FinishExchange(attempt, TRUE)
          /\ CASE op = "finish-par" -> Observe("par", parInput[attempt], parState'[attempt])
               [] op = "redeem-par" /\ parState'[attempt] # "claimed" ->
                  Observe("par", parInput[attempt], parState'[attempt])
               [] op = "take-code" /\ codeState'[attempt] = "rejected" ->
                  Observe("code", codeInput[attempt], codeState'[attempt])
               [] op = "validate-code" /\ codeState'[attempt] = "failed" ->
                  Observe("code", codeInput[attempt], codeState'[attempt])
               [] op = "finish-code" -> Observe("code", codeInput[attempt], codeState'[attempt])
               [] OTHER -> TRUE
    /\ cursor' = cursor + 1
    /\ UNCHANGED scenario

ReportFinal ==
    /\ cursor = Len(Schedule) + 1
    /\ (scenario = "code-at-expiry" => now = codeDeadline)
    /\ (scenario = "par-at-expiry" => now = ParExpiry)
    /\ UNCHANGED <<vars, scenario>>
    /\ Observe("final", "", "")
    /\ cursor' = cursor + 1

ReplayNext == ReplayStep \/ ReportFinal \/ (cursor = Len(Schedule) + 2 /\ UNCHANGED <<vars, scenario, cursor>>)

=============================================================================
