# OpenID4VCI Repository Contract

This repository owns the transport-independent OpenID4VCI protocol model,
issuer and wallet state transitions, generated protobuf contracts, bounded
codecs, optional HTTP framing, and protocol conformance fixtures.

See the [crate list](../README.md#package-availability) for the public Rust
packages. Applications supply storage, key management, and trust policy.

## Transport obligations

HTTP adapters must authenticate access tokens and authorize credential,
deferred-transaction, and notification identifiers before invoking the issuer
engine. Response-encryption commitments and nonce replay protection remain
mandatory across every transport.

Use the bounded protobuf codec for untrusted protobuf and ProtoJSON inputs.
Platform bindings and HTTP adapters must preserve the typed validation results
and memory-ownership rules of the protocol boundaries they expose.
