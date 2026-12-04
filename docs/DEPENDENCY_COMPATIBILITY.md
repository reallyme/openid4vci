# Rust dependency compatibility

The workspace and `fuzz/` have independent Cargo lockfiles. Maintain both graphs
together. The minimum supported Rust version remains 1.100.

Published ReallyMe dependencies use compatible patch ranges, including
`^0.8.2` for SSI and `^0.4.1` for ZK API. Release Readiness pins the Buffa
runtime to the exact version of the protobuf generator. The lockfiles record
the exact versions used by CI. Review SSI family updates together and validate
both lockfiles.

## Upstream constraints

The following constraints prevent a graph containing only the newest stable
version of every transitive package. Replacing an exact upstream requirement
with a local override would bypass the producer's compatibility contract.

| Dependency | Constraint | Required upstream change |
| --- | --- | --- |
| `generic-array` 0.14.7 | `crypto-common` 0.1.7 requires exactly `=0.14.7`; even the stable 0.14.9 patch is rejected by resolution. Arkworks' `digest` 0.10 dependency retains this graph. | An upstream `crypto-common` compatibility release or migration of its consumers to the newer digest API. |
| `matchit` 0.8.4 | Axum 0.8.9 requires exactly `=0.8.4`, so the stable 0.8.6 patch cannot resolve. | An Axum release with an updated router requirement. |
| Other transitive major versions | Parent releases still require older major versions of the packages listed below. | Compatible parent releases; adding another direct dependency does not replace a parent's constrained version. |
| Transitive prereleases | Crypto 0.5.1 requires `slh-dsa` 0.2.0-rc.5 exactly, excluding stable 0.2.0. The fuzz workspace also resolves `x448` 0.14.0-pre.12 and its `ed448-goldilocks` 0.14.0-pre.15 dependency. Their stable releases 0.6.0 and 0.9.0 are from older API lines. | Crypto provider releases that support compatible stable API lines. |

These are dependency-resolution and compatibility limitations. They must not be
hidden by disabling algorithms, removing public features, ignoring advisories,
or weakening the release checks.

The remaining older third-party API families are:

- Cryptography and arithmetic: `constant_time_eq`, `crypto-common`, `digest`,
  `educe`, `generic-array`, `getrandom`, `itertools`, `num-bigint`, `rand`,
  `rand_chacha`, `rand_core`, and `sha3`.
- Parsing and encoding: `asn1-rs-derive`, `asn1-rs-impl`, `base-x`,
  `const-str`, `nom`, and `rusticata-macros`.
- Allocation: `allocator-api2`.
- Procedural macros: `syn` and `synstructure`.
- Platform support: `r-efi`, `wasi`, `windows-link`, `windows-sys`,
  `windows-targets`, and its architecture-specific packages.

Some current versions of these packages coexist with older constrained
versions. Use `cargo tree --workspace --all-features --invert PACKAGE@VERSION`
to identify the producer that owns an older requirement.

## Validation and security

Both lockfiles must pass the strict advisory audit:

```sh
scripts/audit_committed_lockfiles.sh
```

Release verification requires approved crates.io packages, compatible versions,
and registry checksums in both lockfiles. After dependency updates, run the
packaging, advisory, and duplicate-version checks and validate the native and
Wasm builds.
