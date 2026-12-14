# Rust dependency compatibility

The workspace and `fuzz/` have independent Cargo lockfiles. Review changes to
the SSI dependency family together and validate both graphs from a clean
checkout. The manifests define the compatible version ranges. The lockfiles
record the exact crates.io versions and checksums used by CI. The Buffa runtime
must match the protobuf generator exactly.

## Upstream constraints

| Dependency | Constraint |
| --- | --- |
| `generic-array` | The Arkworks graph still uses `digest` 0.10. Its `crypto-common` 0.1.7 dependency pins `generic-array` to 0.14.7. |
| `matchit` | Axum 0.8.9 pins the router to 0.8.4. |
| X448 and Ed448 in the fuzz graph | The Crypto X448 provider uses the prerelease X448 and Ed448 API families together. |

Use `cargo tree --workspace --all-features --invert PACKAGE@VERSION` to
identify the package that owns a constraint. The dependency policies in
the two `deny.toml` files name the affected packages.

## Validation and security

Both lockfiles must pass the strict advisory audit:

```sh
scripts/audit_committed_lockfiles.sh
```

Release verification requires approved crates.io packages, compatible versions,
and registry checksums in both lockfiles. After dependency updates, run the
packaging, advisory, and duplicate-version checks and validate the native and
Wasm builds.
