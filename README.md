# OpenID4VCI on Spring Security

A Java implementation of OpenID for Verifiable Credential Issuance (OID4VCI) 1.0, sharing the Spring
configuration conventions and credential-format handling of the sibling
[oid4vp](../oid4vp) project (OpenID4VP 1.1 — presentation).

## Modules

| Module | Purpose |
|---|---|
| `oid4vci-core` | Format-agnostic protocol model: Credential Offer, Credential Issuer Metadata, Credential Configuration, Token/Nonce request-response, Credential Request/Response, Proof-of-Possession JWT constants |
| `oid4vci-test-fixtures` | Hand-transcribed OID4VCI spec examples (no bulk `examples/` directory exists upstream to vendor wholesale) |
| `oid4vci-issuer-core` | Non-Spring Issuer orchestration: pre-authorized-code bookkeeping, nonce issuance, access-token minting, proof-of-possession verification, per-format credential building |
| `oid4vci-wallet-core` | Non-Spring Wallet orchestration: credential-offer parsing, token exchange, proof building, dispatches issued credentials into `oid4vp-core`'s `HeldCredential` |
| `oid4vci-issuer-web` | Plain Spring MVC controllers over issuer-core — no custom `AuthenticationProvider`; the Credential Endpoint's bearer-token check is a standard `oauth2ResourceServer()` concern, not a novel authentication act the way validating a `vp_token` is in oid4vp |
| `oid4vci-spring-boot-autoconfigure` | `oid4vci.issuer.*` properties and default beans |
| `oid4vci-demo-issuer` | Runnable demo Issuer app — live-tested end to end for both formats, see "Running the demo issuer" below |
| `oid4vci-demo-wallet` | Runnable demo Wallet app — live-tested obtaining both formats from `oid4vci-demo-issuer` over real HTTP, see "Running the demo wallet" below. Also depends on `oid4vp-wallet-core`; its `/present` endpoint presents an obtained credential to a separately-running `oid4vp-demo-verifier` — live-tested end to end for both formats, see "Cross-repo interop" below |

## Prerequisites

- **Java 21** and **Maven 3.9+** (see [oid4vp's README](https://github.com/darkedges/spring-boot-oid4vp/blob/main/README.md#prerequisites) for a local,
  no-root install if you don't have them).
- **The sibling `oid4vp` reactor must be built and installed into your local `~/.m2` first** — this
  project depends on `oid4vp-core`, `oid4vp-format-sdjwt-vc`, `oid4vp-format-mdoc`, and (from the demo
  Wallet onward) `oid4vp-wallet-core` as ordinary SNAPSHOT Maven dependencies, resolved only from the
  local repository (no shared Nexus/Artifactory):

  ```bash
  cd ../oid4vp && mvn -q install -DskipTests
  ```

  Re-run this whenever `oid4vp` changes and you want oid4vci to pick it up.

## Building

```bash
mvn clean install
```

## Running the demo issuer

```bash
mvn -pl oid4vci-demo-issuer install -am -DskipTests
java -jar oid4vci-demo-issuer/target/oid4vci-demo-issuer.jar   # listens on :8092
```

Then walk the pre-authorized_code flow by hand:

```bash
# 1. Seed a demo offer (claims + pre-authorized code)
OFFER=$(curl -s http://localhost:8092/demo/offer)
CODE=$(echo "$OFFER" | jq -r '.grants."urn:ietf:params:oauth:grant-type:pre-authorized_code"."pre-authorized_code"')

# 2. Redeem it for an access token
TOKEN=$(curl -s -X POST http://localhost:8092/token \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code" \
  --data-urlencode "pre-authorized_code=$CODE" | jq -r '.access_token')

# 3. Fetch a c_nonce, build a jwt-type proof of possession bound to it (ES256, typ
#    "openid4vci-proof+jwt", the wallet's public key in the JWT header -- see ProofJwtBuilder)

# 4. POST /credential with the token + proof, credential_configuration_id
#    "UniversityDegreeCredential" (dc+sd-jwt) or "org.iso.18013.5.1.mDL" (mso_mdoc)
```

Both formats were confirmed working end to end this way against a live instance.

### Payment accounts (profile `payment`)

Adds `PaymentAccount`, the demo bank's SCA attestation (EUDI TS12): a wallet signs a payment with its key. It is issued only to a key in
an Android phone's secure hardware (see "Hardware keys" below), from an offer that needs a code. Two settings are required, and the
issuer doesn't start without them:

- **`PAYMENT_ANDROID_APPS`**: the wallet apps accepted, as `package.name=sha256` of the signing certificate, comma-separated.
- **`PAYMENT_BANK_ENCRYPTION_JWK`**: the bank's **public** P-256 encryption key, as a JWK. The wallet encrypts each payment to it, so the
  merchant can't read it. A private key is refused, because this is published.

Two more are optional:

- **`PAYMENT_ACCOUNT_CHECK_URL`**: asked before each offer, with `{"account_ref":"..."}`. Only an answer of `{"allowed":true}` lets the offer be
  made; anything else, or no answer, is a refusal. A new account is a new key that can pay, so a bank may refuse one for a while, such as
  after the customer's phone number moved to a new SIM.
- **`PAYMENT_ESCROW_TRUSTEES`**: who can open a payment's sealed copy in a dispute, any two of the three together, as
  `{"bank":<jwk>,"scheme":<jwk>,"regulator":<jwk>}`. **Public** P-256 keys. They are served as `dispute_escrow` in the Type Metadata, so
  the wallet takes them from the bank, never from a shop. An account keeps the ones it was issued with.

The issuer's page then shows **Add a payment account to the wallet**. The account is made up and the same for everyone, and the page
shows the code that a real bank would send separately.

## Running the demo wallet

```bash
mvn -pl oid4vci-demo-wallet install -am -DskipTests
java -jar oid4vci-demo-wallet/target/oid4vci-demo-wallet.jar   # listens on :8093
```

With `oid4vci-demo-issuer` also running on `:8092`:

```bash
curl -X POST "http://localhost:8093/wallet/obtain?issuerUrl=http://localhost:8092"
curl http://localhost:8093/wallet/credentials
```

`/wallet/obtain` drives the whole flow itself — fetches the issuer's metadata and a demo offer, exchanges
the code, builds real proofs of possession, and requests both `UniversityDegreeCredential` (`dc+sd-jwt`)
and `org.iso.18013.5.1.mDL` (`mso_mdoc`) — confirmed live: both come back correctly held, with the right
claims, parsed via `oid4vp-format-sdjwt-vc`/`oid4vp-format-mdoc`'s own `HeldCredential.parse` factories.

## Cross-repo interop — Issuer→Wallet→Verifier, live-tested end to end

A credential obtained by `oid4vci-demo-wallet` from `oid4vci-demo-issuer` can be presented to a
separately-running `oid4vp-demo-verifier`, confirmed live for both formats (`dc+sd-jwt` against the
verifier's "demo" registration, `mso_mdoc` against "demomdoc", including the latter's encrypted
`direct_post.jwt` response). This closed three gaps surfaced by live testing:

1. `oid4vp-demo-verifier`'s `IssuerKeyResolver` resolves an issuer's key from the credential's own
   embedded certificate chain (SD-JWT VC's `x5c` / mdoc's `x5chain`) first, falling back to fetching a
   JWKS endpoint only for its own hardcoded `demo.wallet-base-url` — so an oid4vci-issued credential is
   only verifiable by it once the credential itself carries a certificate chain. `DemoIssuerKeyConfig`
   loads two checked-in PKCS12 keystores (`demo-issuer-signing-key.p12`, `demo-issuer-mdoc-key.p12` — same
   `keytool` technique as `demo-verifier-signing-key.p12`) instead of generating chain-less keys fresh
   every startup; both `SdJwtVcCredentialIssuanceService` (takes a `certificateChain` constructor param,
   embedding `x509CertChain` into the JWS header) and `MsoMdocCredentialIssuanceService` embed the
   resulting leaf cert. The SD-JWT VC keystore's leaf is CA-issued (not self-signed) by a throwaway
   `keytool`-generated "oid4vci Demo CA" root — the OpenID Conformance Suite's HAIP `x5c` chain check
   rejects a self-signed leaf, and separately rejects a self-signed trust anchor if it's *included* in
   `x5c`, so only the (non-self-signed) leaf goes in `x5c`, not the root. `IssuerKeyResolver` still trusts
   the embedded leaf outright either way, with no path validation.
2. `oid4vci-demo-issuer`'s `UniversityDegreeCredential` `vct` is issuer-relative (`/vct/...`), resolved
   per request against whichever base URL a client actually reached this issuer at (see
   `RequestBaseUrl`/`SdJwtVcCredentialConfiguration#resolvedVct`), with `SdJwtVcTypeMetadataController`
   serving real SD-JWT VC Type Metadata there — not the fixed `https://demo.oid4vp.example/employee_credential`
   placeholder this previously matched `oid4vp-demo-verifier`'s "demo" registration DCQL query on: the
   OpenID Conformance Suite does a real HTTP GET straight to `vct` for Type Metadata, which that
   non-routable placeholder domain could never satisfy. `oid4vp-demo-verifier`'s `application.yml` now
   lists both the placeholder (still used by `oid4vp-demo-wallet`'s own self-issued demo credential) and
   `http://localhost:8092/vct/UniversityDegreeCredential` (matching the live-tested example below) in its
   `vct_values` array — a different deployment (Docker network alias, public tunnel) needs its own entry
   there to match whatever base URL the Wallet actually used. The mdoc `doctype` and both formats' claim
   names still match regardless.
3. `WalletIssuanceOrchestrator.obtainCredentials` resolved and used a holder-binding private key during
   issuance but discarded it afterward, returning only `HeldCredential`s — leaving no way to later sign a
   presentation. It now returns `List<HolderBoundCredential>` (credential + binding `ECKey` pair);
   `MutableCredentialStore` keeps that pairing and `oid4vci-demo-wallet`'s new `/present` endpoint
   (mirroring `oid4vp-demo-wallet`'s own `WalletController.present(...)`) uses it to back a
   `HolderKeyResolver` for `WalletAuthorizationResponseBuilder`.

Try it: with `oid4vci-demo-issuer` (`:8092`), `oid4vci-demo-wallet` (`:8093`), and `oid4vp-demo-verifier`
(`:8090`) all running, and after `/wallet/obtain` as above,

```bash
curl -X POST http://localhost:8093/present -H 'Content-Type: application/json' \
  -d '{"verifierAuthorizeUrl":"http://localhost:8090/oid4vp/authorize/demo"}'      # dc+sd-jwt
curl -X POST http://localhost:8093/present -H 'Content-Type: application/json' \
  -d '{"verifierAuthorizeUrl":"http://localhost:8090/oid4vp/authorize/demomdoc"}'  # mso_mdoc
```

## Running under Docker

`docker-compose.yml` builds and runs `oid4vci-demo-issuer` and `oid4vci-demo-wallet` as containers:

```bash
mvn install -DskipTests        # from the repo root, after the sibling oid4vp prerequisite above
docker compose up --build
```

Only these two apps live here, same scope as `oid4vp`'s own `docker-compose.yml` (just its Wallet +
Verifier) — a Verifier isn't baked into this stack at all, since the Wallet's `/present` endpoint takes the
Verifier's authorize URL as a per-request parameter (see "Cross-repo interop" above), so it can target a
locally-run `oid4vp-demo-verifier`, `oid4vp`'s own `docker compose` stack, or a publicly-hosted one equally
well, with zero config here either way. To drive the same flow shown above with both apps containerized,
curl the Wallet's published port from the host but pass the **Issuer's docker-compose service name**, not
`localhost`, as `issuerUrl` — that value is resolved by the Wallet *container's* own DNS, not by your host's
`curl`:

```bash
curl -X POST "http://localhost:8093/wallet/obtain?issuerUrl=http://issuer:8092"
curl -X POST http://localhost:8093/present -H 'Content-Type: application/json' \
  -d '{"verifierAuthorizeUrl":"http://localhost:8090/oid4vp/authorize/demo"}'
```

(`verifierAuthorizeUrl` above assumes a Verifier running directly on the host, reachable at
`localhost:8090` — if it's containerized too, e.g. via `oid4vp`'s own `docker compose`, join that compose
network instead and use its service name the same way.)

`oid4vci-demo-issuer/src/main/resources/application-docker.yml` (activated by `SPRING_PROFILES_ACTIVE=docker`
in `docker-compose.yml`) overrides `oid4vci.issuer.credential-issuer` to the docker-compose service name
(`http://issuer:8092`) instead of `localhost`, since that value is embedded verbatim into the served
Credential Issuer Metadata document and must be a URL the Wallet container can actually reach.
`oid4vci-demo-wallet` needs no such file at all — every URL it calls is a per-request parameter, never
baked-in config. If you rename the `issuer` service in `docker-compose.yml`, update
`application-docker.yml` to match.

### Hosting behind Cloudflare

**A deployment needs its own signing keys.** The ones in this repository are for local development: anyone can read them. Under the
`cloudflare` profile the issuer refuses to start without yours. Make them outside the repository, in the directory you give as
`DEMO_KEYS_DIR`:

```bash
keytool -genkeypair -alias demo-issuer -keyalg EC -groupname secp256r1 -dname "CN=<your issuer>" -validity 730 \
  -storetype PKCS12 -keystore "$DEMO_KEYS_DIR/issuer.p12"
keytool -genkeypair -alias demo-issuer-mdoc -keyalg EC -groupname secp256r1 -dname "CN=<your issuer> mdoc" -validity 730 \
  -storetype PKCS12 -keystore "$DEMO_KEYS_DIR/issuer-mdoc.p12"
```

Set `DEMO_SIGNING_KEYSTORE_PASSWORD` and `DEMO_SIGNING_MDOC_KEYSTORE_PASSWORD`. A self-signed leaf is left out of the SD-JWT's
`x5c`; HAIP-conformant verifiers need one issued by a CA they trust. Anything that pins the previous key must be given the new one.

To expose the demo publicly — e.g. Issuer on `issuer.zkp.au`, Wallet on `vciwallet.zkp.au` (deliberately
distinct from `oid4vp`'s own `wallet.zkp.au`/`verify.irving.au` pairing — this Wallet does real issuance
and presentation, not a second self-issuing demo Wallet at the same address) — activate the **`cloudflare`**
Spring profile instead of (not in addition to) `docker`:

```bash
docker compose -f docker-compose.yml -f docker-compose.cloudflare.yml up -d --build
```

`application-cloudflare.yml` in `oid4vci-demo-issuer` sets `credential-issuer` to the public HTTPS domain
rather than the docker-compose-internal service name — same reasoning as `oid4vp`'s own
`application-cloudflare.yml` files. If you're using a different domain, edit that file (and
`docker-compose.tunnel.yml`'s comment) to match.

You still need to actually get traffic to the containers. `docker-compose.tunnel.yml` layers on a
`cloudflared` connector for this — see its header comment for the one-time dashboard setup (create a
tunnel, add the two Public Hostname routes, copy the token):

```bash
CLOUDFLARE_TUNNEL_TOKEN="<token from the dashboard>" docker compose \
  -f docker-compose.yml -f docker-compose.cloudflare.yml -f docker-compose.tunnel.yml up -d --build
```

## Known gotchas (Spring Boot 4.1 + Jackson 2/3 coexistence)

`spring-boot-starter-web` in Spring Boot 4.1 pulls in `spring-boot-starter-jackson`, which brings
**Jackson 3** (`tools.jackson.core:jackson-databind`) onto the classpath alongside whatever Jackson 2
(`com.fasterxml.jackson.core:jackson-databind`) this project (and oid4vp) already depend on directly. Both
end up bundled in the fat jar. Consequences, confirmed live against a running demo issuer, not just in
theory:

- **Returning a Jackson-2 `JsonNode`/`ObjectNode` directly from a `@RestController` method silently
  breaks**: the Jackson-3 message converter doesn't recognize the Jackson-2 type, and Spring Boot 4.1
  apparently prefers it, so it falls back to plain bean introspection — serializing `JsonNode`'s own
  `isXxx()` predicate methods as if they were getters, producing garbage like
  `{"array":false,"object":true,...}` with a 200 status and no error. oid4vp's own `AuthorizeController`
  already documented and worked around this (return a pre-serialized `String` via `.toString()`, with
  `produces = MediaType.APPLICATION_JSON_VALUE`) — every controller in `oid4vci-issuer-web` follows the
  same pattern.
- **The read side has the mirror-image failure**: `@RequestBody JsonNode` throws
  `InvalidDefinitionException: Cannot construct instance of com.fasterxml.jackson.databind.JsonNode` at
  request time, for the same reason in reverse. Fix: accept `@RequestBody String` and parse it manually
  with a local Jackson-2 `ObjectMapper` (see `CredentialController`).
- **`NimbusJwtDecoder.withJwkSetUri(...)` only trusts RS256 by default** — unrelated to the Jackson issue,
  but hit on the same live run: an ES256-signed access token was rejected with "Another algorithm
  expected" until `.jwsAlgorithm(SignatureAlgorithm.ES256)` was added explicitly (see
  `Oid4vciIssuerAutoConfiguration.jwtDecoder`).

## Design notes

- **Credential format identifiers**: OID4VCI 1.0's published spec text uses `vc+sd-jwt` for SD-JWT VC
  (an earlier SD-JWT VC draft's spelling); OpenID4VP 1.1 uses the newer `dc+sd-jwt`. Both refer to the
  same format. Rather than duplicate `oid4vp-core`'s `CredentialFormat` enum with a second,
  oid4vci-specific type, `CredentialFormat.fromIdentifier` in oid4vp-core was extended to also recognize
  `vc+sd-jwt` as an alias for `DC_SD_JWT` — its `@JsonValue` output (what oid4vp itself emits) is
  unchanged, so this project's own Issuer Metadata stays spec-literal (`vc+sd-jwt`) while still sharing
  one format enum with oid4vp end to end.
- **v1 scope**: Pre-Authorized Code grant only (`urn:ietf:params:oauth:grant-type:pre-authorized_code`).
  No external Authorization Server, no Authorization Code Grant/PKCE, no deferred or batch issuance yet.
- **Why there's no `oid4vci-spring-security` module**: unlike OpenID4VP (where validating a `vp_token`
  *is* the authentication act, requiring a custom `AuthenticationProvider`/`AbstractHttpConfigurer`),
  none of OID4VCI's v1 endpoints need a novel authentication mechanism. The Token Endpoint mints a bearer
  token as ordinary business logic; the Credential Endpoint is protected by a standard OAuth2 bearer
  access token, which Spring Security's built-in `oauth2ResourceServer()` already solves.

## Multi-tenant issuers

One issuer deployment can serve many tenants, one per AuthStack environment, through oid4vp's `oid4vc-tenancy` module (see its
`docs/multi-tenancy.md`). A tenant is reached in three ways:

| Routing | Example |
|---|---|
| Platform subdomain | `https://bank.issuer.zkp.au` |
| Verified custom domain | `https://issuer.bank.example` |
| Path on the shared host | `https://issuer.zkp.au/t/bank` |

A path tenant's metadata is at the inserted well-known URL, such as `/.well-known/openid-credential-issuer/t/bank`. Without
`oid4vc.tenancy.enabled=true`, an issuer is single-tenant, exactly as before.

**The demo issuer** turns this on with profiles. Its default profile is unchanged and single-tenant.
- **`tenancy`:** serves every tenant.
  - **The `zkp` tenant** is the issuer as it was. It is served on the platform origins themselves (`https://issuer.zkp.au`) and keeps
    signing with the demo's own keys, so wallets and verifiers that trust them keep working.
  - **Other tenants** sign with keys of their own.
  - **Proofing:** a Wallet starts proofing at its tenant and collects the offer there. The proofing service still calls the single
    `/proofing/result` endpoint with the platform's secret, and the session it names says which tenant the result is for. A tenant's
    `settings.proofing` (`enabled`, `credentialConfigurationId`) tailors proofing for that tenant.
  - **Configuration:** see `application-tenancy.yml` for the environment variables (AuthStack, the platform worker, the CA, and the
    admin API for the console).
- **`postgres`:** keeps tenants, their keys, the issuer's state and proofing sessions in PostgreSQL. See `application-postgres.yml` for
  `ISSUER_DATABASE_*`, `TENANT_KEY_ENCRYPTION_KEY` and `ISSUER_STORE_ENCRYPTION_KEY`.

```
SPRING_PROFILES_ACTIVE=cloudflare,tenancy,postgres
```

**How it works.**
- **`IssuerContext`:** each request's tenant and Credential Issuer Identifier. `IssuerContextResolver` resolves it from the request,
  in place of `RequestBaseUrl`.
- **`IssuerKeys`:** the signing and mdoc keys, per tenant. With tenancy, every tenant has its own keys, created on first use and
  certified by the deployment's CA. Without tenancy, the application's `ECKey` and `MdocIssuerKeyMaterial` beans are used, as before.
- **Isolation:** whatever the issuer keeps between requests (pre-authorized and authorization codes, PAR `request_uri`s, nonces,
  offers, the claims behind an access token) is stored under a key scoped to its tenant (`IssuerContext.scope`). What one tenant
  issued is unknown to every other. The default tenant's keys are unscoped, so single-tenant code that stores codes directly keeps
  working.
- **Access tokens** carry `iss` and `aud`, both the tenant's identifier. `IssuerAccessTokenDecoder` (the `JwtDecoder` bean) checks
  them, and the signature, against the tenant of the request.
- **Per-tenant settings,** edited from the AuthStack console:
  - `credentialConfigurationsSupported`, `batchCredentialIssuanceMaxSize` and `clientAttestation` (the trusted Wallet Provider);
  - a setting a tenant leaves out falls back to the deployment's `oid4vci.issuer.*` value;
  - the console's admin API refuses settings that wouldn't work.

**Offers from the tenant's own backend (the tenant offer API).** A tenant's system (a bank, say) creates offers for its people:
```
POST   /tenant-api/v1/offers           { credentialConfigurationIds, claims, reference, holderKeyThumbprint?, expiresIn? }
DELETE /tenant-api/v1/offers/{reference}
```
- **Who may call:** an application of the tenant's own AuthStack environment that the tenant lists in its settings
  (`tenantApi.clients`), with a client-credentials token. See oid4vp's `docs/multi-tenancy.md`, "Tenant APIs". The application's
  security configuration must let `/tenant-api/**` through without the resource server, as for `/admin/api/**`; the controller checks
  the token itself.
- **`reference`:** the tenant's own name for the offer, such as a hire. While its offer is live, creating it again returns the same one;
  `DELETE` withdraws it.
- **`holderKeyThumbprint`:** pins the key the wallet must prove (RFC 7638); a proof with any other key is `invalid_proof`.
- **Lifetime:** `expiresIn`, from 60 to 3600 seconds (default 600). Claims are strings, and names starting `__oid4vci.` are refused.

**The tenant's say at issuing time (the issuance hook).** With `issuanceHook.url` in its settings, the issuer asks the tenant before it
signs a credential of a referenced offer, and tells it after:
- **The calls:** `POST <url>/authorize` and `POST <url>/issued`, each with `{ reference, credentialConfigurationId, format,
  holderKeyThumbprint }`. `issued` also carries the `credential` itself (the tenant's own) and its `credentialDigest`.
- **Authentication:** `Authorization: Bearer` with a 60-second JWT (`typ hook+jwt`) signed by the tenant's own issuer key, the one at
  its `/jwks`: `iss` the tenant's identifier, `aud` the URL called, a `jti`, and `body_sha256` of the exact body.
- **The answer to authorize:** `200 {"allow": true}` issues; `403` or `409` (with an optional `reason`) answers the wallet
  `credential_request_denied`. Anything else, or no answer within 5 seconds, issues nothing and answers `503 temporarily_unavailable`.
  A batch is issued whole or not at all.
- **issued** is retried in the background (after 1, 5 and 30 seconds), since the credential is already in the wallet; the tenant
  treats it as idempotent per reference and format.

**Notifications (a wallet says it deleted a credential).** With `oid4vci.issuer.notifications-enabled=true` (the demo issuer's
setting) the issuer serves the OID4VCI Notification Endpoint and advertises `notification_endpoint`.
- **In the Credential Response:** `notification_id`, and this issuer's own `notification_authorization`
  (`{ access_token, token_type: "DPoP", expires_in }`).
- **The notification token** is for deleting long after the access token has expired. It is good only for notifying about that
  response, and only with a DPoP proof signed by the holder key of the response's first credential. It lasts
  `oid4vci.issuer.notification-token-ttl` (default five years). Removing a retired tenant key ends the tokens it signed.
- **The request:** `POST /notification { notification_id, event, event_description? }`, `204`. Events: `credential_accepted`,
  `credential_failure`, `credential_deleted`. Repeating one changes nothing.
- **For the tenant:** `GET /tenant-api/v1/offers/{reference}/notifications`, for offers with a reference.
- **A deletion revokes nothing.** It is recorded and shown.
- **The application must** put the endpoint behind its resource server, with
  `.dPoP(dpop -> dpop.authenticationConverter(new IssuerDpopAuthenticationConverter(issuers)))`. That converter also makes DPoP
  work for path-routed tenants, where the plain request URL lacks `/t/<slug>`.

**Hardware keys (Android key attestation).** A credential configuration can be issued only to a key in a phone's secure hardware.
- **`oid4vci.issuer.hardware-key-configurations`** lists those `credential_configuration_id`s. Other configurations still take a `jwk`.
- **`oid4vci.issuer.android-apps`** lists the accepted apps as `package.name=sha256`, the hash being that of the app's signing
  certificate. Without any, every `x5c` proof is refused.
- **The wallet** uses the UTF-8 bytes of the `c_nonce` as the attestation challenge when it makes the key, and sends the
  certificate chain as `x5c` in the proof's header, instead of `jwk`.
- **What is checked:** the chain ends at one of Google's root keys; the key was made in secure hardware for this nonce, can only
  sign, and needs a strong biometric (never a PIN) for every signature; the phone is locked and runs its maker's software; and the
  app is accepted.
- **Revoked keys:** no certificate in the chain may be on [Google's list](https://android.googleapis.com/attestation/status). The issuer
  fetches the list when it first needs it and then about once a day. If it can't, it uses its last copy for up to 3 days, then answers
  503 instead of issuing. An issuer that can't reach the internet needs a copy:
  **`oid4vci.issuer.attestation-revocation-list`** is its address.
- **`oid4vci.issuer.type-metadata`** adds members to a configuration's SD-JWT VC Type Metadata, as a JSON object keyed by
  configuration id. A payment credential uses it for `category` and `transaction_data_types`.

**Persistent stores (`oid4vci-issuer-jdbc`).** Add the module and set `oid4vci.issuer.store.type=jdbc`. The issuer then keeps what it
holds between requests in PostgreSQL, through the application's `DataSource`, instead of in memory: codes, PAR requests, nonces,
offers, the claims behind access tokens, and DPoP and attestation replay records. Several instances share it, and it survives a restart.
- **One table**, `oid4vci_issuer_entry`, created at start-up.
- **Keys are stored only as SHA-256 hashes,** because a code or a nonce is a bearer secret.
- **Payloads, which can be someone's identity details, are encrypted with AES-256-GCM** under `oid4vci.issuer.store.encryption-key`
  (`ISSUER_STORE_ENCRYPTION_KEY`, base64 of 32 random bytes; required). Each is bound to its row.
- **Single-use entries are read and removed in one statement,** so a code is redeemed once even when instances race for it.
- **Expired entries are swept** as new ones are added.
- **`oid4vci.issuer.store.offer-ttl`** (default 24 hours) bounds how long an offer by reference is kept.

**SPI changes.**
- `CredentialIssuanceService` and `AuthorizationClaimsResolver` gained context-aware default methods. Existing single-tenant
  implementations, such as the bank's, compile and behave unchanged.
- `oid4vci.issuer.credential-endpoint-path`, `nonce-endpoint-path` and `attestation-challenge-endpoint-path` now move the endpoint
  itself. Before, they changed only what the metadata advertised.

## Bank staff onboarding

See [bank-onboarding](bank-onboarding/README.md) for the PostgreSQL-backed HR portal, passport credential presentation, bank staff issuance, and wallet sign-in.
