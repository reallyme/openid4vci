\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

---------------------------- MODULE TraceOutput ----------------------------
EXTENDS Sequences, TLC

\* Replay observations contain only strings and integers. TLC writes one
\* tuple per transition so the fixture generator can check the complete trace.
ReplayRow(fields) == PrintT(<<"REPLAY">> \o fields)
Flag(value) == IF value THEN 1 ELSE 0

=============================================================================
