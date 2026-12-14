\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

------------------------- MODULE OAuthCodeRetentionReplay -------------------
EXTENDS OAuthCodeRetention, TokenFamilyObservations

VARIABLES scenario, position, now

Cases == {"live-then-abandoned-claim", "late-refresh", "late-refresh-then-replay", "stalled-refresh"}
Ticks(count) == [i \in 1..count |-> <<"tick", 0>>]
Sweep == <<"collect", 0>>
AtLateRefresh == << <<"publish-pair", 1>> >> \o Ticks(RefreshLifetime - 1)

Schedule == CASE scenario = "live-then-abandoned-claim" ->
        <<Sweep, <<"abandon", 1>>, Sweep>>
    [] scenario = "stalled-refresh" -> AtLateRefresh \o
        << <<"load-refresh", 1>>, <<"load-refresh", 2>>, Sweep >> \o Ticks(1) \o
        << <<"publish-refresh", 1>>, Sweep, <<"publish-refresh", 2>> >>
    [] OTHER -> AtLateRefresh \o << <<"load-refresh", 1>>, <<"publish-refresh", 1>> >> \o
        (IF scenario = "late-refresh-then-replay" THEN << <<"replay", 1>> >> ELSE <<>>) \o
        Ticks(AccessLifetime - 1) \o <<Sweep>> \o Ticks(1) \o <<Sweep>>

ReplayInit == Init /\ scenario \in Cases /\ position = 1 /\ now = 0

Observe(op, actor, decision) ==
    LET indexed == retained' /\ ~revoked' /\ original' = "published"
        usable(token) == indexed /\ tokenLeft'[token] > 0
        slot == CASE ~retained' -> "absent"
                  [] revoked' -> "revoked"
                  [] original' = "published" -> "published"
                  [] OTHER -> "claimed"
        accessCount == IF indexed THEN 1 + Flag(refresh'[1] = "finished") + Flag(refresh'[2] = "finished") ELSE 0
    IN FamilyRow(<<scenario, position, now', op, FamilyInput(actor), decision>>,
                 <<slot, "absent">>,
                 <<usable(OriginalAccess), usable(FamilyRefresh), usable(AccessFrom(1)),
                   usable(AccessFrom(2)), FALSE, FALSE>>,
                 <<accessCount, Flag(indexed)>>)

ReplayStep ==
    /\ position <= Len(Schedule)
    /\ LET op == Schedule[position][1]
           actor == Schedule[position][2]
       IN /\ now' = IF op = "tick" THEN now + 1 ELSE now
          /\ CASE op = "tick" -> Tick
               [] op = "abandon" -> AbandonOriginal
               [] op = "publish-pair" -> PublishOriginal
               [] op = "load-refresh" -> StartRefresh(actor)
               [] op = "publish-refresh" ->
                    IF ENABLED PublishRefresh(actor) THEN PublishRefresh(actor) ELSE AbandonRefresh(actor)
               [] op = "replay" -> Replay
               [] op = "collect" -> IF ENABLED Collect THEN Collect ELSE UNCHANGED vars
          /\ CASE op = "tick" -> TRUE
               [] op = "publish-refresh" ->
                    Observe(op, actor, IF refresh'[actor] = "finished" THEN "accepted" ELSE "rejected")
               [] op = "replay" -> Observe(op, actor, "rejected")
               [] op = "collect" -> Observe(op, actor, IF retained' = retained THEN "unchanged" ELSE "collected")
               [] OTHER -> Observe(op, actor, "accepted")
    /\ position' = position + 1
    /\ UNCHANGED scenario

ReportFinal ==
    /\ position = Len(Schedule) + 1
    /\ CASE scenario = "live-then-abandoned-claim" -> now = 0
          [] scenario = "stalled-refresh" -> now = RefreshLifetime
          [] OTHER -> now = RefreshLifetime - 1 + AccessLifetime
    /\ UNCHANGED <<vars, scenario, now>>
    /\ Observe("final", 0, "")
    /\ position' = position + 1

ReplayNext == ReplayStep \/ ReportFinal \/
    (position = Len(Schedule) + 2 /\ UNCHANGED <<vars, scenario, position, now>>)

=============================================================================
