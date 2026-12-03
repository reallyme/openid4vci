// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Kani models the erasure writes. The compiler barrier itself uses assembly
// and does not change the memory being modeled.
#[allow(dead_code)] // Referenced by the Kani stubs.
pub(crate) fn omit_assembly_optimization_barrier<T: ?Sized>(_value: &T) {}
