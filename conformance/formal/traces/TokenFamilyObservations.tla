\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

----------------------- MODULE TokenFamilyObservations ----------------------
EXTENDS TraceOutput, Naturals

FamilyInput(actor) == CASE actor = 1 -> "first" [] actor = 2 -> "second" [] OTHER -> ""

\* Slots describe the first digest and a separate control digest. Usability
\* describes the first pair, two refreshed access tokens, and the second pair.
\* Physical index counts also include expired entries awaiting collection.
FamilyRow(header, slots, usable, indexes) ==
    ReplayRow(header \o slots \o [i \in 1..Len(usable) |-> Flag(usable[i])] \o indexes)

=============================================================================
