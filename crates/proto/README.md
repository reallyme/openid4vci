# reallyme-openid4vci-proto

Generated Buffa protobuf messages for the versioned
`reallyme.openid4vci.v1` contract.

This crate is message-only: it contains no HTTP, Connect, provider, storage, or
domain-validation runtime. Native Buffa generation supplies wiping field
owners, redacted Debug output, strict ProtoJSON unknown-field rejection,
borrowed views, and clear/drop zeroization. Binary unknown fields are discarded
instead of retained. The crate packages the source schemas and language-neutral
ProtoJSON/protobuf fixtures used by the platform SDK tests.

The separately published `openid4vci-proto-codec` crate owns bounded decoding
of untrusted protobuf and ProtoJSON input. Consumers should pair that codec
with this message crate rather than decoding untrusted input directly.

The codec exposes ProtoJSON only for a sealed allowlist of generated
`reallyme.openid4vci.v1` messages. Successful binary and ProtoJSON encodes return
zeroizing owners; runtime adapters must make any unavoidable transfer into an
HTTP, FFI, or platform-owned buffer explicit.

JSON is a generated ProtoJSON request convenience. Results remain one fully
generated protobuf response with a typed result/error outcome.

Add the crate from crates.io with:

```sh
cargo add reallyme-openid4vci-proto@0.4.1
```

Licensed under either the MIT License or the Apache License, Version 2.0.
