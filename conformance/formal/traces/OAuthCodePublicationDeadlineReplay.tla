\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

------------------ MODULE OAuthCodePublicationDeadlineReplay -----------------
EXTENDS OAuthCodePublicationDeadline, TokenFamilyObservations

VARIABLES scenario, position

Cases == {"publish-before-deadline", "reject-at-deadline", "reject-after-collection", "reject-after-replacement"}
Ticks(count) == [i \in 1..count |-> <<"tick", 0>>]
ClaimFirst == << <<"claim", 1>>, <<"prepare", 1>> >>
PublishFirst == <<"publish-pair", 1>>
Sweep == <<"collect", 0>>

Schedule == CASE scenario = "publish-before-deadline" ->
        ClaimFirst \o Ticks(PublicationLifetime - 1) \o <<Sweep, PublishFirst>>
    [] scenario = "reject-at-deadline" ->
        ClaimFirst \o Ticks(PublicationLifetime) \o <<PublishFirst, Sweep>>
    [] scenario = "reject-after-collection" ->
        ClaimFirst \o Ticks(PublicationLifetime) \o <<Sweep, PublishFirst>>
    [] OTHER -> ClaimFirst \o Ticks(PublicationLifetime) \o
        <<Sweep, <<"claim", 2>>, <<"prepare", 2>>, PublishFirst, <<"publish-pair", 2>>>>

ReplayInit == Init /\ scenario \in Cases /\ position = 1

Observe(op, attempt, decision) ==
    LET first == phase'["first"] = "published"
        second == phase'["second"] = "published"
        slot == IF owner' \in Attempts THEN "claimed"
                ELSE IF first \/ second THEN "published" ELSE "absent"
        tokenCount == Flag(first) + Flag(second)
    IN FamilyRow(<<scenario, position, now', op, FamilyInput(attempt), decision>>,
                 <<slot, "absent">>, <<first, first, FALSE, FALSE, second, second>>,
                 <<tokenCount, tokenCount>>)

ReplayStep ==
    /\ position <= Len(Schedule)
    /\ LET op == Schedule[position][1]
           actor == Schedule[position][2]
           attempt == FamilyInput(actor)
       IN /\ CASE op = "tick" -> Tick
               [] op = "claim" -> Claim(attempt)
               [] op = "prepare" -> Prepare(attempt)
               [] op = "publish-pair" -> Resolve(attempt)
               [] op = "collect" -> IF ENABLED Collect THEN Collect ELSE UNCHANGED vars
          /\ CASE op \in {"tick", "prepare"} -> TRUE
               [] op = "publish-pair" ->
                    Observe(op, actor, IF phase'[attempt] = "published" THEN "accepted" ELSE "rejected")
               [] op = "collect" -> Observe(op, actor, IF owner' = owner THEN "unchanged" ELSE "collected")
               [] OTHER -> Observe(op, actor, "accepted")
    /\ position' = position + 1
    /\ UNCHANGED scenario

ReportFinal ==
    /\ position = Len(Schedule) + 1
    /\ IF scenario = "publish-before-deadline" THEN now + 1 = deadline["first"] ELSE now = deadline["first"]
    /\ UNCHANGED <<vars, scenario>>
    /\ Observe("final", 0, "")
    /\ position' = position + 1

ReplayNext == ReplayStep \/ ReportFinal \/
    (position = Len(Schedule) + 2 /\ UNCHANGED <<vars, scenario, position>>)

=============================================================================
