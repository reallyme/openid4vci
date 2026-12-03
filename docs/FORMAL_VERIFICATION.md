# Formal verification

OpenID4VCI verification focuses on credential authorization, binding data to
the issuance transaction, and ordering security-sensitive state changes. The
HTTP adapter composes token validation with the issuer engine. The engine
uses provider interfaces for proof verification, issuance, and storage. Each
check states the provider behavior it assumes.

## CI and proof bounds

The formal verification workflow runs the issuer, HTTP, and wallet Kani
packages in independent jobs. Each harness gets 10 minutes, and each package
verification step gets 25 minutes.
A timeout leaves the proof incomplete and fails its check. The other packages
finish independently, and the aggregate check requires every package to pass.
Keep unwinding checks enabled and use Kani's per-harness timings to distinguish
time spent proving a property from runner setup or dependency compilation.
[Workflow](../.github/workflows/formal-verification.yml).

TLC has a separate download budget and a five-minute checking budget. Its
runner discovers each configured model, requires the matching TLA+ module,
and prints the module name before checking it. Each configuration fixes the
state space and selects the invariants or temporal properties TLC explores.

## Issuer authorization and transport

The [Kani harnesses](../crates/issuer/src/tests/credential_policy_proofs.rs)
call the production authorization and transport decisions. The authorization
harness checks both selector forms and matching and mismatching configuration
IDs using distinct representative values. The transport harness checks all
eight combinations of request encryption policy, whether the request was
authenticated and decrypted, and whether the wallet supplied response
encryption parameters. Both the Credential and Deferred Credential Endpoints
use that transport check before reaching the issuance provider or resolver.

The [credential dispatch tests](../crates/issuer/src/tests/credential_dispatch_tests.rs)
exercise the production issuer engine with parsed requests and concrete
provider results.

- A request naming a credential configuration reaches the issuance provider
  only when it matches the grant's approved configuration. Conflicting,
  missing, and empty selectors fail. A configuration mismatch stops both
  issuance and preflight before the proof verifier runs.
- The provider receives the original authorization context, including the
  opaque subject/grant handle, and the exact request selector. This applies to
  both immediate issuance and the creation of a deferred transaction.
- When the selected policy requires a proof, dispatch requires an accepted JWT
  verification receipt and successful nonce consumption. Missing proofs,
  rejected proofs, wrong proof families, missing nonces, and rejected nonce
  consumption each prevent issuance. The provider receives the key from the
  receipt, and nonce consumption receives the grant's rate-limit partition.

The issuer engine receives authorization from the caller. The access-token
validator authenticates the token and establishes the exact mapping from an
opaque `credential_identifier` to an approved configuration. The verifier
authenticates the proof and its key, the nonce manager enforces single use, and
the issuance provider binds the returned key to the credential it signs. The
dispatch regressions use the baseline OpenID4VCI policy and plaintext
transport with a single JWT proof.

```sh
cargo install --locked kani-verifier --version '=0.68.0'
cargo kani setup
cargo kani -p openid4vci-issuer --no-default-features --features native -Z unstable-options -Z stubbing
```

The configuration harness sets a loop bound for its fixed-size inputs and
keeps unwinding checks enabled. See the [Kani user guide](https://model-checking.github.io/kani/usage.html).

## Protected HTTP endpoints

The [HTTP harnesses](../crates/http/src/tests/credential_dispatch_proofs.rs)
check the production token-binding and dispatch functions used by the Axum
route. The first harness varies token validation, DPoP policy and verification,
and the token's confirmation binding. The second checks how the dispatcher
handles those security outcomes, parsing errors, selector authorization, and
credential configuration availability.

- Failed token validation and failed required DPoP verification stop dispatch
  before it reads the body or authorizes the selector. The adapter also rejects
  a sender-constrained token on the bearer-only lane and a token without a
  confirmation binding on the DPoP lane.
- Validator errors, unknown selectors, insufficient authorization, and missing
  policy prevent the issuance call. Success forwards the authenticated token
  to the selector validator and uses the configuration approved by that
  validator to select the policy.

The harnesses model provider results and a bounded body reader. Route
regressions exercise the HTTP wiring and observe the selector validator and
issuer calls. Verifier cryptography, token format parsing, and the deployment's
grant-to-selector mapping are outside this proof.

The Notification and Deferred Credential Endpoint routes use a shared
dispatcher. Its [Kani harness](../crates/http/src/tests/protected_dispatch_proofs.rs)
checks that header, token, and DPoP failures stop before body polling, and that
an invalid body or denied authorization prevents the operation callback.
Success forwards the same request and authorization to the callback once.
The [header harness](../crates/http/src/tests/security_header_proofs.rs) checks
the shared cardinality and text guard used for Authorization, DPoP, and both
client-attestation headers. It covers missing headers, duplicate values, and
non-text values. [Axum route tests](../crates/http/tests/axum_issuer_tests/protected_dispatch.rs)
exercise actual header parsing, token validation, DPoP target binding,
authorization, and provider call counts on both routes.

```sh
cargo kani -p openid4vci-http --no-default-features --features axum -Z unstable-options -Z stubbing
```

## Attestation binding and batch order

The [issuer harnesses](../crates/issuer/src/tests/attestation_binding_proofs.rs)
exercise the production key comparison, attestation coverage, and batch mapping.
The issuer command above runs these harnesses alongside the authorization and
transport checks.

- A credential-binding key matches trusted attestation evidence only when its
  public JWK coordinates, normalized public key bytes, and algorithm agree
  with the same attested key. The harness varies each comparison independently.
- For ordinary JWT proofs, each proof needs a matching key in its own receipt.
  Direct attestation and ETSI JWT expansion require a single receipt covering
  every binding key in attested order. The coverage harnesses use up to two
  proof and receipt slots and two symbolic keys per receipt. Required attestation
  rejects uncovered keys before nonce consumption or issuance.
- For batches of up to two symbolic keys, the issuance and response encoding
  helpers each preserve count and order. An empty or mismatched batch fails
  before the first callback. A callback failure stops the batch at that slot
  and returns the typed error.

Attestation trust and proof signature validation remain provider obligations.
The batch proof models signing and encoding as callbacks and checks how the
issuer supplies and retains their outputs. Each credential provider is
responsible for embedding the supplied key in the signed credential. The HTTP
example tests inspect the resulting SD-JWT and mdoc credentials, and the
issuer tests exercise immediate and deferred encoding with concrete payloads.

## Proof request binding

The [proof harnesses](../crates/issuer/src/tests/proof_request_binding_proofs.rs)
check the protected JWT type and the production issuance dispatch for a single
JWT proof. The JWT type must be `openid4vci-proof+jwt`. Dispatch stops if
validation rejects a receipt whose proof family differs from the request.

The endpoint harness uses the JWT verifier's production claim validation with
bounded parsed values. The audience must match the configured Credential Issuer
Identifier. A supplied `iss` must match the authorized OAuth client, and an
anonymous grant must omit it. With a required nonce, a missing nonce or a
rejection from the nonce manager prevents the issuance callback. The harness
checks that nonce consumption receives the original proof nonce. It models
signature verification as successful and nonce authentication as a two-value
decision. A second dispatch harness checks that two proofs with different or
missing nonces stop before nonce consumption.

The [signed-proof regression](../crates/issuer/tests/jose_proof_tests/request_binding.rs)
exercises the full endpoint with the production JOSE verifier and nonce manager.
It checks that the endpoint rejects an unadvertised proof family, a wrong JWT
type, incorrect audience and client claims, and unknown, foreign, expired,
and replayed nonces.

## Nonce replay state

Kani checks nonce lifetime arithmetic across every `u64` timestamp and TTL
input. Issuance requires a positive TTL within the configured maximum and a
representable expiry. Admission and replay pruning share one exclusive expiry
comparison, so a nonce expires at the exact stored timestamp. The manager
regression exercises this boundary at the largest representable timestamp.
[Nonce harnesses](../crates/issuer/src/tests/nonce_expiry_proofs.rs).

The [TLA+ nonce model](../conformance/formal/NonceReplay.tla) explores all interleavings of
three consumption attempts and clock advancement for three distinct nonce
identifiers and two grants. TLC checks that each identifier is accepted at most
once across all grants, acceptance requires an authentic and unexpired nonce,
and replay capacity tracks only live accepted identifiers. The model checks the
transition between full and available capacity as entries expire.

The model assumes an atomic replay lookup and insert, nondecreasing timestamps
in admission order, a fixed authenticated expiry per nonce, and a replay
domain shared by every consumer. Deployments must establish these conditions.
The in-process `AuthenticatedNonceManager` uses a mutex for the atomic step.
Per-grant admission limits and eviction, HMAC verification, and the durability
of replica-shared stores are outside the model's state space.

## Deferred issuance state

The [response encryption harnesses](../crates/issuer/src/tests/response_encryption_proofs.rs)
check the shared Rust dispatch used by the Credential and Deferred Credential
Endpoints. Transport policy and response encryption validation run before the
issuance callback can consume a nonce or the deferred callback can resolve a
transaction. The harnesses vary transport, policy, and parameter validation
outcomes and check that response encoding receives the same parameters that
passed validation for that request.

The deferred harness uses two symbolic poll keys and independent validation
and resolution outcomes, including pending and ready responses. It models
cryptographic validation and response encryption as provider callbacks.
The [JWE regression](../crates/issuer/tests/jose_jwe_tests/deferred_poll.rs)
uses the real JOSE providers. It checks that each response decrypts with its
poll's key, that the other key cannot decrypt it, and that an unadvertised
algorithm or an off-curve key leaves the deferred resolver uncalled.

The [TLA+ deferred issuance model](../conformance/formal/DeferredIssuance.tla)
checks three polls of one transaction across two grants, two possible response
keys, three clock values, and one service stop and restart. Pending polls leave
the transaction available. A ready transaction can be claimed at most once,
before expiry, by its owning grant and only after that poll's encryption
parameters pass validation. A delivered response uses the claiming poll's key.

A stop discards in-flight validation and undelivered responses. The model
checks that service downtime can cross the absolute expiry, restart preserves
the claim state, and a response lost after a committed claim cannot make the
record available again. Expiry is checked at claim time. The model assumes an
atomic, persistent claim and an absolute clock that never rolls back.

The [HTTP claim regression](../crates/http/tests/axum_issuer_tests/deferred_claim.rs)
checks the production route with an injected grant validator and a resolver
using the in-memory reference store. Two grants share one OAuth client. The
other grant is denied before resolution, exactly one of two concurrent owner
polls gets the credential, and polling at the expiry boundary fails.

The [claim durability model](../conformance/formal/DeferredClaimDurability.tla)
starts with a ready record and explores three polls over as many as three
successive storage generations. It separates staging a claim, confirming it
is durable, and acknowledging it. Recovery can discard a staged claim. An
already durable claim stays consumed even when its response is lost, and
callbacks from a superseded generation cannot acknowledge or confirm a claim.
TLC checks that at most one poll receives an acknowledgment and that every
acknowledged claim stays consumed after recovery. It also checks grant
ownership, expiry at the time of claim, and monotonic time across recovery.

The model assumes an atomic claim, fencing of the superseded writer, and
recovery from authoritative durable state. These assumptions apply to whichever
storage backend a deployment chooses. The in-memory HTTP regression covers
the request path. Durability of a deployed adapter requires separate evidence.

### Durable provider acceptance checks

Run these cases against the deployment's actual authorization, resolver, and
persistent store. Use the same logical transaction and credential configuration
throughout each case, and an authoritative clock at the point of claim.

1. Create a ready transaction for one grant. Poll with a second grant for the
   same client and configuration. Verify denial before claim, then verify the
   original grant still succeeds. Treat unknown, expired, and consumed
   transaction IDs according to the deployment's documented error policy.
2. Release two owner polls concurrently via independent replicas against the
   same store. Verify one committed claim and one credential response on a
   failure-free run. Retry through either replica and verify rejection.
3. Restart with an unexpired ready record and verify the owner can claim it
   once. With another ready record, pass its original expiry during downtime.
   Verify the restarted resolver rejects it at and after that deadline.
4. Stop a replica after its claim commits and before the response is delivered.
   Restart against the same durable state and verify a retry cannot claim it.
   Also restart the backing store if it has a separate process lifecycle.
5. If the deployment has storage failover, acknowledge a claim, fence the
   old writer, and switch to the recovery target. Verify the acknowledged
   claim stays consumed. Repeat with a claim interrupted before durability
   confirmation and verify the old writer cannot acknowledge it after failover.

The [GitHub formal verification workflow](../.github/workflows/formal-verification.yml)
runs the models on a standard runner with no database or staging service.
Run the same checks locally with Java 17 or later and the
[TLA+ Tools 1.7.4 release](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4).

```sh
bash scripts/check-formal-models.sh /path/to/tla2tools-1.7.4.jar
```

## OAuth authorization code and PAR redemption

The [TLA+ redemption model](../conformance/formal/OAuthRedemption.tla) explores
two competing requests at each stage of one authorization flow. It checks that
a PAR completion consumes the request URI at most once and only for the bound
client while the URI is live. Preliminary browser visits do not consume it.
Denial and failure after a claim leave the PAR consumed. At the token endpoint,
at most one request takes the live code. Leaving the verifier blank fails
before store access. At exact expiry the store removes the code from available
state without granting a claim. After a live take, exchange requires the correct
client and PKCE binding. The store steps are atomic in the model.
Recovery of a deployed store requires separate evidence.
See [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126.html#section-4)
and [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2).

The [Kani exchange harness](../crates/http/src/tests/code_exchange_proofs.rs)
calls the same gate as the repository's conformance authorization server. It
checks that an absent or blank verifier leaves the code store untouched, and
that code lookup failure, a different authenticated client subject or instance,
a mismatched supplied client ID, a malformed verifier, or a mismatched S256
challenge prevents the issuance callback. The proof uses representative strings
and symbolic code lookup and S256 computation. The [example tests](../crates/http/examples/issuer/exchange_token_tests.rs)
exercise the real S256 implementation against RFC 7636 Appendix B and race two
code exchanges through the shared store. The [authorization route tests](../crates/http/examples/issuer/authorize_tests.rs)
race two PAR completions. External authorization servers must enforce these
checks in their own implementations. See [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html#appendix-B).

## Token revocation after authorization-code replay

The [TLA+ revocation model](../conformance/formal/OAuthReplayRevocation.tla)
explores interleavings for two independent authorization codes. It separates
claiming a code, preparing tokens, publishing their validity, sending a
response, and exchanging a refresh token. A recognized replay revokes the code's
token family atomically with its rejection. The model checks these outcomes.

- A replay before publication prevents the original exchange from activating
  its prepared access and refresh tokens.
- A replay after publication invalidates the original access token, the
  refresh token, and any access token derived from refresh. A refresh already
  in flight cannot activate another access token after revocation.
- Repeated replays preserve revocation and leave unrelated code families alone.

The model assumes that a consumed code remains identifiable while its tokens
can be used, that every token in the family has the same revocation authority,
and that publication and revocation serialize against that authority. It
checks token usability even if a response was already being delivered.
Recovery from persistent storage requires separate checks.
[RFC 6749 §4.1.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2)
recommends revoking tokens issued from a replayed authorization code.

The conformance provider uses one in-memory store for code claims, token
publication and replay revocation. Claiming the code leaves a state record.
A replay changes the record to revoked even before publication. For a
published family, replay also removes the refresh token and every access token
indexed to the family within the same lock. An exchange that finishes proof
verification after replay rechecks store state before publishing. The tests
pause code redemption and refresh at proof verification, complete a replay,
and then resume the paused request. A separate test replays a published code
and checks that both the original and refreshed access tokens fail at the
issuer's authorization boundaries while an unrelated code remains usable.
[Store](../crates/http/examples/issuer/store_token_families.rs) and
[race tests](../crates/http/examples/issuer/exchange_token_tests.rs).

### Consumed-code retention

The [TLA+ retention model](../conformance/formal/OAuthCodeRetention.tla)
starts after an authorization code has been taken. It tracks the original
token pair, two refresh attempts, and each access token issued through
refresh. The store's latest expiry is checked against the individual token
lifetimes. An access token published just before refresh expiry can extend
retention beyond that refresh token's lifetime.

Cleanup checks the latest expiry and the ability of an outstanding exchange
to publish in the same atomic transition as deletion. The model continues to
track those facts after deletion so that removing a record cannot by itself
satisfy either invariant. Replay fences publishers and the model preserves
the natural expiry of tokens already issued. An exchange with an expired
refresh token cannot publish, even if it is still running.

The model checks that eligible records are eventually collected under weak
fairness for cleanup. This requires the cleanup worker to run eventually
when deletion stays eligible. It assumes monotonic time, one atomic store
boundary, and a non-reusable code identity. It makes no progress assumption
about an exchange that remains authorized to publish.
[TLA+ weak fairness](https://lamport.azurewebsites.net/tla/book-01-08-21.pdf)

The conformance issuer collects eligible consumed codes every 30 seconds.
The sweep runs under the token-family store lock and removes the expired
family's token indexes. The store keeps the latest expiry even if replay
has already removed the tokens. An original code claim retains its slot
while its handle is live and its publication deadline is in the future.
Refresh publication checks the current refresh deadline and family identity
under the same lock.
The store uses an injectable clock and keeps its highest observed time so
wall-clock rollback cannot restore token validity. The injected-clock tests
cover exact expiry, late refresh, stalled claims, and stale publication
after a family is replaced.
[Token-family store](../crates/http/examples/issuer/store_token_families.rs) and
[retention tests](../crates/http/examples/issuer/token_retention_tests.rs).

### Publication deadline for stalled exchanges

The [TLA+ publication deadline model](../conformance/formal/OAuthCodePublicationDeadline.tla)
assigns each claim a fixed deadline when it is taken. Work may finish after
that deadline or after the claim has been collected. Publication requires
the current claim identity and a time strictly before its deadline in the
same atomic transition. Cleanup becomes eligible at the deadline and can
remove the claim while the worker is still running.

TLC checks that a collected exchange can never publish, including when a
fresh claim occupies the same store slot. With time advancing and an eligible
cleanup eventually running, every admitted claim is eventually published or
collected. This does not depend on the exchange finishing or seeing a
cancellation. Successful publication transfers the pair to the token-family
retention rules. The model uses logical ticks.

The conformance store sets a 60-second publication window when it takes a
code. Publication and cleanup check the stored deadline under the same lock.
The injected-clock tests cover successful publication one second before the
deadline, rejection at the deadline before a sweep runs, and rejection of a
stale handle when a new claim reuses the same digest.
[Token-family store](../crates/http/examples/issuer/store_token_families.rs) and
[retention tests](../crates/http/examples/issuer/token_retention_tests.rs).

## Wallet issuance context

The wallet [issuance](../crates/wallet/src/tests/issuance_binding_proofs.rs)
and [token request](../crates/wallet/src/tests/token_request_binding_proofs.rs) harnesses
check the production binding decisions using bounded issuer, authorization
server, and configuration identifiers.

- An offer must name the trusted Credential Issuer. The selected server and
  any grant hints must be approved by issuer metadata. The selected grant
  must be present and its hint, when supplied, must match the selected server.
  Every offered configuration must be advertised by the issuer, and the
  binding retains only configurations the wallet supports.
- Each token request builder accepts only its own selected grant and keeps
  the approved authorization server identifier for endpoint selection.
- The Credential Request builder obtains its issuer and endpoint from the
  checked route. The routing harness verifies that a configuration selector
  must belong to the bound issuance context before that route is returned.

The harnesses assume trusted metadata and syntactically valid offers, metadata,
and PKCE verifiers. The configuration harness models lookup for usable,
unsupported, and unadvertised identifiers. The harnesses omit destruction of
synthetic fixtures and model the compiler barrier where erasure runs during a
checked operation.
The token request and credential route harnesses take a bound issuance context
as input.
Token endpoint discovery, HTTP routing, and authorization of opaque credential
identifiers from token responses are caller responsibilities.
The [wallet transition tests](../crates/wallet/tests/state_machine_tests.rs)
exercise the public constructors, route retention, and wire serialization. They
also check wallet-initiated issuance and reject updated metadata that changes
the bound endpoint or removes the approved server or selected configuration.
The [wallet and issuer HTTP test](../crates/http/tests/axum_issuer_tests/wallet_route_binding.rs)
uses distinct issuer and authorization-server identifiers and injected
providers. It sends a wallet-built token request through the Axum token route,
then uses a credential identifier from the response in a wallet-built request
to the issuer route. The issuer accepts the authorized identifier and denies a
known identifier outside the token's grant.

```sh
cargo kani -p reallyme-openid4vci-wallet --no-default-features --features native -Z unstable-options -Z stubbing
```

## Common-root ZK issuance

The common-root harnesses check the production profile, hash suite, and intent
comparisons. The issuer requires the exact common-root profile and commitment
claimset. Exact SHA-256
and Poseidon2 identifiers select their respective algorithms. The profile and
algorithm decisions run before the signing callback on the authorized-claims
path. [Common-root harnesses](../crates/issuer/src/tests/common_root_binding_proofs.rs).

The response encoder reconciles the decoded wallet intent against the issued
payload. The harness checks acceptance of matching fixtures and rejection after
flipping a bit at a symbolic byte position in one field. It covers the claims
root, normalized holder key, lineage-tag commitment, wallet-opening commitment,
and opaque lineage claim digest. The comparison runs after canonical decoding
and key normalization and before the credential response is returned.

Issuer tests observe the signer and run both hash lanes. Wire tests exercise
canonical decoding and reject mismatched fields through the public response
encoder. [Issuer tests](../crates/issuer/tests/encode_tests/common_root_issuance.rs)
and [wire tests](../crates/issuer/tests/encode_tests/common_root_wire.rs).

Claim authorization and signing policy come from the issuer
application. The commitment transcript and reserved Merkle leaf derivation
come from `reallyme-zk-api`.

The [lineage wire vectors](../crates/issuer/tests/encode_tests/common_root_lineage_vectors.rs)
check the exact `CLM1` digest in `opaque_lineage_leaf` on the v1 request and
response. They retain the salted digest and finished `LEAF1` digest from two
synthetic relationship cases in each upstream hash lane. The reference script
combines each finished leaf with the approved `age` claim (UTF-8 bytes `42`
and 16 salt bytes of `0x08`) and pads the tree to depth six. SHA-256 uses
Python's `hashlib`, and Poseidon2 uses the pinned Noir/ACIR fixture oracle.
The positive path reconstructs the reference root in `reallyme-zk-api` and
reaches the issuer signer. Supplying the finished leaf as the wire digest
fails before signing. [Reference transcript and oracle entry point](https://github.com/reallyme/zk/blob/8d586811784572ee5422edf363c763c9aab45e74/circuits/check-common-credential-root-v1-commitment-vectors.py).

## Store trace replay

TLC runs selected schedules using the existing authorization redemption,
deferred issuance, and token-family model actions. The replay modules project
the decisions and state visible at the Rust boundaries. Formal CI regenerates those
observations and checks them against the fixtures. Rust CI replays the fixtures
in the conformance issuer example and the Axum issuer tests.
[Schedules](../conformance/formal/traces) and [fixtures](../crates/http/tests/fixtures/formal).

- OAuth replay observes the conformance issuer's PAR redirects, retained
  single-use flag, code availability and expiry, and published access and
  refresh tokens. The route combines adjacent model actions at one instant.
  The injected clock preserves the model's distance from each deadline while
  the example issues codes with its configured lifetime. The schedules cover
  PAR preview, denial, wrong client, expiry, missing and mismatched PKCE
  verifiers, and successful redemption one second before expiry. Both PAR
  completion and code redemption are exercised at exact expiry.
  [OAuth replay test](../crates/http/examples/issuer/oauth_replay_tests.rs).
- Deferred replay exercises the HTTP route with an injected grant validator
  and the actual in-memory ready store. A pending transaction becomes ready
  when the fixture inserts its credential. The replay compares poll decisions,
  store claim counts, and final availability and capacity. It covers a wrong
  grant, competing owner polls, and a ready transaction polled at exact
  expiry. The schedule fixes the order in which competing operations reach
  the store. The existing concurrent test also runs them on separate workers.
  [Deferred replay test](../crates/http/tests/axum_issuer_tests/deferred_replay_tests.rs).
- Token-family replay exercises claim, publication, refresh, code replay, and
  cleanup directly against the conformance issuer's store. At each observed
  transition and at the end of a schedule, it checks the code slots, the
  access and refresh index sizes, and usability of each known token through
  the store's lookups. The publication schedules check the last second of
  the fixed window and rejection at expiry, after cleanup, and while a
  replacement holds the same code digest. The retention schedules use short
  token lifetimes to check that a late refresh extends the cleanup deadline,
  including after revocation, and that an in-flight refresh cannot publish
  at its own token's expiry. The revocation schedules cover a replay before
  publication, after publication, after refresh, and during refresh. Each
  checks that the unrelated family's access and refresh tokens remain usable.
  [Token-family replay tests](../crates/http/examples/issuer/token_family_replay_tests.rs).

Regenerate the fixtures after changing a replay schedule or its projection.

```sh
bash scripts/check-formal-models.sh /path/to/tla2tools-1.7.4.jar --update-traces
cargo test --locked -p openid4vci-http --example issuer --features axum,identity-jose,tls tlc_oauth_redemption_traces
cargo test --locked -p openid4vci-http --test axum_issuer_tests --features axum tlc_deferred_issuance_traces
cargo test --locked -p openid4vci-http --example issuer --features axum,identity-jose,tls tlc_token_family_
```

## Composed application verification

An integrating host supplies metadata discovery, authenticated endpoint
routing, callback and token-response correlation, and the approved facts and
wallet intent used at signing. Check those decisions across concurrent wallet
sessions with the actual issuer and authorization server configuration. A
symbolic protocol model can check agreement once the host fixes the roles,
trust anchors, and channel assumptions. Use the
[durable provider acceptance checks](#durable-provider-acceptance-checks) when
the host supplies a replica-shared deferred store and grant validator.

Kani checks bounded Rust decisions and TLC checks bounded transition systems.
Use refinement checks to establish how model actions correspond to store
behavior, and replay model traces to exercise individual transitions in code.
Use independent vectors where byte-level interoperability matters. Fuzzing
exercises parser and bounds handling, and conformance tests exercise the
protocol over HTTP. Cryptographic primitive and circuit proofs belong with
their implementations. The threat model records the trust assumptions for
composing those guarantees. [Threat model](THREAT_MODEL.md).
