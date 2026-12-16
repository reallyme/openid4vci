# reallyme-openid4vci-types

Validated, transport-independent OpenID4VCI 1.0 domain and HTTP wire types for
ReallyMe issuance infrastructure.

Use these Serde models for OpenID4VCI HTTP JSON. For SDK and RPC integrations,
use `reallyme-openid4vci-proto` with the bounded codec in `reallyme-openid4vci`.

Inbound JSON is size- and depth-bounded, rejects duplicate members, and applies
an explicit closed-object or specification-required extensible-object policy.
Credential and Notification Requests ignore unrecognized top-level parameters
as required by OpenID4VCI 1.0, while nested proof and encryption objects remain
closed. Errors use fixed typed reason codes and do not retain untrusted input.

Add the crate from crates.io with:

```sh
cargo add reallyme-openid4vci-types@0.5.1
```

Licensed under either the MIT License or the Apache License, Version 2.0.
