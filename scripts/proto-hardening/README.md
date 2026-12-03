# Protobuf field ownership

`openid4vci-scalar-policy.mjs` classifies every protobuf string and byte field.
Release Readiness checks that inventory against the schema and the native
ReallyMe Buffa options in `buf.gen.yaml`.

The generator selects wiping field owners, redacts diagnostics, rejects
unknown ProtoJSON fields, discards binary unknown fields, and emits borrowed
views over caller-owned backing. Field decoding delegates to ReallyMe Codec.

Run `scripts/regenerate-openid4vci-proto.sh` to regenerate and verify the
bindings. The script verifies the native ownership contract and the repository
boundary rules before returning success. Generated Rust is never rewritten
by a secondary hardening pass.
