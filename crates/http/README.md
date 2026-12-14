# OpenID4VCI HTTP

`openid4vci-http` provides feature-gated HTTP framing adapters for the ReallyMe
OpenID4VCI Credential Issuer and Wallet boundaries.

The `wallet_harness` module exposes `WalletHarnessState` and
`wallet_harness_router` under the `axum-holder-harness` feature.

The repository includes a synthetic issuer for local conformance testing. See
the [conformance guide](https://github.com/reallyme/openid4vci/blob/main/conformance/README.md)
for setup and fixture safety requirements.

The crate does not own deployment policy, persistence, trust-anchor selection,
or End-User authorization. Applications compose those capabilities explicitly.

See the [ReallyMe OpenID4VCI repository](https://github.com/reallyme/openid4vci)
for architecture, security, and conformance documentation.
