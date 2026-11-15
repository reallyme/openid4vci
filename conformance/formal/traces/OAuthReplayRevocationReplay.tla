\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

---------------------- MODULE OAuthReplayRevocationReplay --------------------
EXTENDS OAuthReplayRevocation, TokenFamilyObservations

VARIABLES scenario, position

Cases == {"before-publication", "after-publication", "after-refresh", "during-refresh"}
Take(code) == << <<"claim", code>>, <<"prepare", code>> >>
Publish(code) == <<"publish-pair", code>>
Respond(code) == <<"respond", code>>
ReplayPrimary == <<"replay", 1>>
RefreshPrimary == <<"load-refresh", 1>>
PublishRefreshed == <<"publish-refresh", 1>>

\* Keep a published control family in every schedule so a replay that
\* accidentally removes an unrelated token fails the projection.
Schedule == Take(2) \o <<Publish(2), Respond(2)>> \o Take(1) \o
    CASE scenario = "before-publication" -> <<ReplayPrimary, Publish(1)>>
      [] scenario = "after-publication" -> <<Publish(1), ReplayPrimary, Respond(1), ReplayPrimary>>
      [] scenario = "after-refresh" -> <<Publish(1), Respond(1), RefreshPrimary, PublishRefreshed, ReplayPrimary>>
      [] OTHER -> <<Publish(1), Respond(1), RefreshPrimary, ReplayPrimary, PublishRefreshed>>

ReplayInit == Init /\ scenario \in Cases /\ position = 1

Slot(code) == CASE code \in revoked' -> "revoked"
                [] exchange'[code] = "available" -> "absent"
                [] exchange'[code] \in {"published", "responded"} -> "published"
                [] OTHER -> "claimed"

Observe(op, code, decision) ==
    FamilyRow(<<scenario, position, 0, op, FamilyInput(code), decision>>,
              <<Slot(1), Slot(2)>>,
              <<<<1, Original>> \in activeAccess', 1 \in activeRefresh',
                <<1, Refreshed>> \in activeAccess', FALSE,
                <<2, Original>> \in activeAccess', 2 \in activeRefresh'>>,
              <<Cardinality(activeAccess'), Cardinality(activeRefresh')>>)

ReplayStep ==
    /\ position <= Len(Schedule)
    /\ LET op == Schedule[position][1]
           code == Schedule[position][2]
       IN /\ CASE op = "claim" -> TakeCode(code)
               [] op = "prepare" -> PrepareExchange(code)
               [] op = "respond" -> FinishExchange(code)
               [] op = "publish-pair" -> IF ENABLED PublishExchange(code) THEN PublishExchange(code) ELSE AbandonExchange(code)
               [] op = "replay" -> RejectReplay(code)
               [] op = "load-refresh" -> StartRefresh(code)
               [] op = "publish-refresh" -> FinishRefresh(code)
          /\ CASE op \in {"prepare", "respond"} -> TRUE
               [] op = "publish-pair" ->
                    Observe(op, code, IF <<code, Original>> \in activeAccess' THEN "accepted" ELSE "rejected")
               [] op = "publish-refresh" ->
                    Observe(op, code, IF <<code, Refreshed>> \in activeAccess' THEN "accepted" ELSE "rejected")
               [] op = "replay" -> Observe(op, code, "rejected")
               [] OTHER -> Observe(op, code, "accepted")
    /\ position' = position + 1
    /\ UNCHANGED scenario

ReportFinal ==
    /\ position = Len(Schedule) + 1
    /\ UNCHANGED <<vars, scenario>>
    /\ Observe("final", 0, "")
    /\ position' = position + 1

ReplayNext == ReplayStep \/ ReportFinal \/
    (position = Len(Schedule) + 2 /\ UNCHANGED <<vars, scenario, position>>)

=============================================================================
