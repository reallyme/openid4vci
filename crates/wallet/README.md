# reallyme-openid4vci-wallet

Wallet-side protocol support for OpenID for Verifiable Credential Issuance
1.0.

The crate provides validated builders and state transitions for Credential
Offers, authorization and token requests, proof-bearing Credential Requests,
signed issuer metadata, and encrypted Credential Responses. Network transport,
secure key storage, user consent, and durable wallet storage are supplied by the
integrating application.

## Security boundary

- JSON, metadata, and referenced offers are validated before becoming domain
  types.
- Token and credential builders require a `ValidatedIssuance` bound to issuer
  metadata and an allow-listed authorization server. Offer-initiated flows also
  bind the selected grant and offered configurations; wallet-initiated flows
  bind configurations directly from validated issuer metadata.
- Key-proof signing requires a signer-reported RFC 7638 thumbprint that matches
  the public JWK embedded in the proof.
- `KeyProofJwtRequest::from_metadata` derives the audience from authenticated
  issuer metadata. Supply the typed `NonceResponse` exactly when the issuer
  advertises a Nonce Endpoint. Apply profile checks before proof construction.
  All proofs in a batch must share the same audience and nonce.
- Proof and response-encryption inputs are bounded and typed.
- Plaintext serialization is unavailable when issuer metadata requires request
  encryption or the Wallet requests an encrypted response.
- A plaintext response is rejected after response encryption was requested.
- Pre-authorized codes, authorization codes, and transaction codes use
  secret-bearing owners with redacted debug output and best-effort zeroization.

Add the crate from crates.io with:

```sh
cargo add reallyme-openid4vci-wallet@0.5.1
```

Licensed under either the MIT License or the Apache License, Version 2.0.
