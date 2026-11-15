\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

---------------------- MODULE DeferredIssuanceReplay ----------------------
EXTENDS DeferredIssuance, TraceOutput

VARIABLES scenario, cursor

Cases == {"last-instant-claim", "pending-and-expiry", "unauthorized-leaves-ready"}
Tick == <<"tick", 0>>
MakeReady == <<"ready", 0>>
Schedule == CASE scenario = "last-instant-claim" ->
        <<MakeReady, Tick, <<"validate", 1>>, <<"validate", 2>>, <<"validate", 3>>,
          <<"resolve", 3>>, <<"finish", 3>>, <<"resolve", 2>>>>
    [] scenario = "unauthorized-leaves-ready" -> <<MakeReady, Tick, <<"validate", 1>>>>
    [] OTHER -> << <<"validate", 1>>, <<"resolve", 1>>, Tick, MakeReady, <<"validate", 2>>,
            Tick, <<"resolve", 2>>, <<"validate", 3>>, <<"resolve", 3>> >>

ReplayInit ==
    /\ Init
    /\ scenario \in Cases
    /\ inputs = [poll \in Polls |->
        [grant |-> IF scenario # "pending-and-expiry" /\ poll = 1 THEN OtherGrant ELSE Owner,
         key |-> "key-a", valid |-> TRUE]]
    /\ cursor = 1

Observe(operation, grant, decision) ==
    ReplayRow(<<scenario, cursor, now', operation, grant, decision, Expiry,
                Flag(transaction' = "ready" /\ now' < Expiry), Flag(transaction' = "consumed")>>)

ReplayStep ==
    /\ cursor <= Len(Schedule)
    /\ LET op == Schedule[cursor][1]
           poll == Schedule[cursor][2]
       IN /\ CASE op = "tick" -> AdvanceTime
               [] op = "ready" -> Ready
               [] op = "validate" -> Validate(poll)
               [] op = "resolve" -> Resolve(poll)
               [] op = "finish" -> Finish(poll, TRUE)
          /\ IF op = "ready" THEN Observe("ready", "", transaction')
             ELSE IF op = "tick" THEN TRUE
             ELSE LET grant == IF inputs[poll].grant = Owner THEN "owner" ELSE "other"
                  IN CASE op = "validate" /\ state'[poll] = "rejected" ->
                          Observe("poll", grant, "unauthorized")
                       [] op = "resolve" /\ state'[poll] # "claimed" ->
                          Observe("poll", grant, state'[poll])
                       [] op = "finish" -> Observe("poll", grant, state'[poll])
                       [] OTHER -> TRUE
    /\ cursor' = cursor + 1
    /\ UNCHANGED scenario

ReportFinal ==
    /\ cursor = Len(Schedule) + 1
    /\ (scenario = "pending-and-expiry" => now = Expiry)
    /\ UNCHANGED <<vars, scenario>>
    /\ Observe("final", "", "")
    /\ cursor' = cursor + 1

ReplayNext == ReplayStep \/ ReportFinal \/ (cursor = Len(Schedule) + 2 /\ UNCHANGED <<vars, scenario, cursor>>)

=============================================================================
