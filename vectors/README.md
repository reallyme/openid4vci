# OpenID4VCI Test Vectors

This directory contains reusable protocol vectors shared by crate tests and the
conformance harness. Vector files belong here when they describe protocol data
or expected validation behavior without depending on a single test runner.

Conformance-suite configuration, reports, and runner-specific fixtures remain
under `conformance/`.

The checked-in catalogs use the `reallyme.openid4vci.v1` conformance fixture
schema. The enclosed OpenID4VCI and JOSE inputs use their protocol wire formats.
Regenerate the final-spec and trust-evidence vectors, protobuf and ProtoJSON
goldens, and fuzz inputs from the repository root with

```sh
cargo test --locked -p openid4vci-conformance --all-features --test fixture_generation regenerate_fixtures -- --ignored --exact
```

`openid4vci-trust-evidence.json` fixes the validation clock and policy in the
conformance runner. Its signature-verifier fixture rejects the single-byte
zero signature and accepts the nonzero fixture signature, allowing portable
claim-policy and signature-rejection outcomes without embedding private keys.
