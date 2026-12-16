# nest-secure-channel

A NestJS request-security layer that defaults to **plaintext JSON + HMAC-SHA256 request-header signatures**, encrypts only the request bodies of explicitly marked sensitive endpoints, and always returns plaintext responses. On top of HTTPS it adds cross-instance replay protection, shared rate limiting, and a Node.js reference client.

The project validates and hosts a communication protocol. It does not invent custom cryptographic algorithms and does not present application-layer signing or encryption as absolute protection against packet capture or scraping.

> **Current status**: Protocol v2 is implemented: tiered signed/encrypted requests, plaintext responses, shared Redis nonce replay protection, shared rate limiting, Node.js reference client, login/order business examples, and unit/e2e test suites. The commands and protocol details below describe the current repository.

## Security Goals

The current release:

- Default tier (`signed`): plaintext JSON requests signed with HMAC-SHA256 over method, raw target, audience, kid, timestamp, nonce, and raw-body digest.
- Sensitive tier (`encrypted`): request body encrypted as Flattened JWE (`ECDH-ES`, `P-256`, `A256GCM`) for endpoints such as login; still requires valid signature headers.
- Responses: always plaintext JSON (`Cache-Control: no-store` on protected routes); no response encryption or one-time response key pairs.
- Replay protection: timestamp window plus client nonce consumed once through Redis `SET NX PX`; nonce TTL is derived as `2 × tolerance`; works across instances.
- Public discovery endpoint (`/v1/secure-channel/keys`) for server public keys, active encryption kid, accepted signing kids, audience, and signature version.
- Shared Redis-backed rate limiting with separate `signed` and `sealed` buckets.
- Node.js reference client and integration tests against a real Redis instance.

## Security Boundaries

Application-layer signatures and encryption only raise the cost of packet capture, replay, protocol reverse engineering, and automated scripting. They do not change the fact that the client handles plaintext.

- HTTPS authenticates the server and protects transport; application-layer signing or JWE is not a replacement for TLS.
- The `signed` tier does **not** hide request or response bodies: TLS termination layers, proxies, logs, and browser DevTools can read them. The `encrypted` tier only hides the request body.
- Secrets embedded in a client (browser bundle, mobile app, shared HMAC key) can be extracted. Signing is **not** client authentication; real authorization still requires Bearer/session credentials, quotas, and behavioral risk controls. Never use signature verification as authorization.
- Replay protection stops captured requests from being replayed and tampered requests from passing, but scrapers can run the normal client workflow. Rate limits, authentication, and risk controls remain the primary anti-abuse tools.
- Neither signing nor encryption hides traffic metadata such as IP addresses, timing, routes, or message sizes.
- Login and orders are demonstrations using fixed credentials and process memory, not a production authentication system or cross-instance business idempotency guarantee.

## Technology Stack

### Existing Foundation

- NestJS 12
- `@nestjs/platform-node` with `NodeAdapter`
- TypeScript 6, ESM, and NodeNext
- pnpm
- Vitest and Supertest

### Key Dependencies

| Dependency              | Purpose                                                            |
| ----------------------- | ------------------------------------------------------------------ |
| `jose 6.x`              | Flattened JWE, JWK, JWKS, JWK thumbprints                          |
| `redis 6.x`             | Nonce replay storage, atomic `SET NX PX`, and shared rate limiting |
| `@nestjs/config`        | Environment configuration loading                                  |
| `zod 4.x`               | Environment, signature-header, JWE, and payload validation         |
| `@nestjs/throttler`     | Route-level rate-limiting lifecycle                                |
| `helmet`                | Baseline HTTP security headers                                     |
| `tsx`                   | Local TypeScript client and key utility execution                  |
| `@testcontainers/redis` | Integration tests against a real Redis instance                    |

The project does not introduce `node-rsa`, `crypto-js`, or a custom RSA/AES construction. HMAC and SHA-256 use `node:crypto`.

## Architecture

```text
Node.js Client                                   NestJS Server
      │                                                │
      │  GET /v1/secure-channel/keys (optional cache)   │
      │───────────────────────────────────────────────>│
      │  discovery: keys, activeKid, signingKids,       │
      │             audience, signatureVersion          │
      │<───────────────────────────────────────────────│
      │                                                │
      │  POST /v1/examples/orders  (signed tier)        │
      │  x-sc-kid / x-sc-timestamp / x-sc-nonce /       │
      │  x-sc-signature    +    plaintext JSON body     │
      │───────────────────────────────────────────────>│
      │              SecureTransportGuard (HTTPS)       │
      │              ThrottlerGuard (signed bucket)     │
      │              ChannelSecurityGuard:              │
      │                verify signature (no Redis)      │
      │                consume nonce (SET NX PX)        │
      │                business handler                 │
      │<───────────────────────────────────────────────│
      │                 plaintext JSON response         │
      │                                                │
      │  POST /v1/examples/login  (encrypted tier)      │
      │  signature headers  +  Flattened JWE body       │
      │───────────────────────────────────────────────>│
      │              verify signature                   │
      │              JWE decrypt + payload schema       │
      │              consume nonce (SET NX PX)          │
      │              business handler                   │
      │<───────────────────────────────────────────────│
      │                 plaintext JSON response         │
```

## Protocol Specification

### HTTP Endpoints

| Method | Path                      | Tier       | Description                                                                    |
| ------ | ------------------------- | ---------- | ------------------------------------------------------------------------------ |
| `GET`  | `/v1/secure-channel/keys` | `public`   | Discovery: public keys, `activeKid`, `signingKids`, `audience`, signature version |
| `POST` | `/v1/examples/login`      | `encrypted`| Sensitive example: JWE request body, plaintext login response                  |
| `POST` | `/v1/examples/orders`     | `signed`   | Order example: plaintext body + Bearer token in `Authorization`                 |
| `POST` | `/v1/examples/messages`   | `signed`   | Message receipt example: plaintext request and response                         |
| `GET`  | `/v1/examples/catalog`    | `signed`   | Signed GET example with empty-body digest                                       |

Discovery response fields:

- `keys`: public JWKS entries for request-body encryption (never contains private fields such as `d`).
- `activeKid`: server encryption key ID used for new encrypted requests.
- `signingKids`: currently accepted HMAC signing key IDs (secrets are never published).
- `audience` and `signatureVersion`.

### Tiers and Route Decorators

| Tier        | Request body                            | Typical use                                                   |
| ----------- | --------------------------------------- | ------------------------------------------------------------- |
| `signed`    | Plaintext JSON + four signature headers | Default for most business APIs; credentials go in `Authorization` |
| `encrypted` | Flattened JWE + four signature headers  | Login passwords, payment data, identity numbers, secrets      |
| `public`    | Plaintext, no signature                 | `GET /` and discovery endpoint                                |

Decorators `@SignedChannel()`, `@EncryptedChannel()`, and `@PublicChannel()` set tier metadata and bind `SecureTransportGuard`, `ThrottlerGuard`, and `ChannelSecurityGuard` (or only `SecureTransportGuard` for public). A route without tier metadata guarded by `ChannelSecurityGuard` defaults to `signed` (fail-closed).

Because channel decorators bind guards, apply **exactly one** channel decorator per route: at class level when every route shares a tier, otherwise at method level. Do not stack a class-level decorator with method-level overrides, or NestJS will run the guard chain twice (duplicating signing work and rate-limit counts).

Rate limiting uses named buckets `signed` (`SIGNED_LIMIT`, default 60) and `sealed` (`SEALED_LIMIT`, default 20) over `RATE_LIMIT_WINDOW_MS`, with IPv6 `/64` aggregation. Signing failures and replay attempts still count against the rate limit.

### Signature Headers (fixed four)

| Header          | Format                                                        |
| --------------- | ------------------------------------------------------------- |
| `x-sc-kid`      | Signing key id, `[A-Za-z0-9_-]{1,64}`                         |
| `x-sc-timestamp`| 13-digit Unix milliseconds (`Date.now()`)                     |
| `x-sc-nonce`    | 16 random bytes, Base64URL (22 characters)                    |
| `x-sc-signature`| HMAC-SHA256, Base64URL (43 characters)                       |

The request target includes method and path/query and is not canonicalized; there is no request ID because responses are no longer encrypted.

### Canonical Signature Base

The canonical base is the UTF-8 JSON encoding of this fixed-order array:

```text
[
  'nest-secure-channel/signature',
  1,
  audience,
  kid,
  timestamp,          // decimal string
  nonce,
  method,             // uppercase HTTP method
  target,             // raw request-target: pathname + search, no canonicalization
  bodyDigest          // base64url(sha256(rawBodyBytes)); empty body uses sha256(empty)
]
```

- `target`: client uses `url.pathname + url.search`; server uses `req.originalUrl` (raw request target, not decoded or stripped).
- `bodyDigest`: computed over the exact bytes sent/received. The client signs the buffer/string it sends; the server uses `req.rawBody`, never a re-serialized parsed JSON body.
- Signature: `HMAC-SHA256(secret, canonical)` encoded as Base64URL, compared with `crypto.timingSafeEqual` (mismatched lengths fail immediately).
- Field order, domain separator, and version belong to the wire protocol; changing them requires upgrading both server and clients.

### Verification Order and Replay Protection

The single verification pipeline in `ChannelSecurityGuard`:

```text
Parse signature headers (shape/size checks)
  → timestamp window check (|now - timestamp| <= tolerance; no Redis)
  → look up signing secret by kid
  → compute body digest + canonical base + HMAC, constant-time compare
  → encrypted tier only: JWE decrypt + plaintext schema validation
  → Redis SET NX PX nonce consume (atomic first-writer-wins)
  → business handler (once)
```

Invariants:

- Failed verification never decrypts; failed decryption never consumes; requests failing any check never touch Redis.
- Nonce consumption happens before business side effects and is not rolled back when business logic fails.
- Invalid requests cannot consume another request's nonce.
- Real side-effecting operations still need a separate idempotency key; a one-time nonce is not a long-term idempotency mechanism.

Replay details:

- `SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS`: default `60000` (range 5000–120000).
- Nonce TTL is derived as `2 × tolerance` (covers the entire freshness window); there is no separate TTL setting to misconfigure.
- Redis key: `secure-channel:nonce:{audience}:{sha256Base64url(nonce)}`; command: `SET key '1' NX PX ttlMs`. Only `'OK'` (the first writer) succeeds; duplicates return `401 SIGNATURE_INVALID`.
- Redis failures return `503 SECURE_CHANNEL_UNAVAILABLE` via `RedisService.execute`; there is no in-memory fallback and no blind retry.
- Production Redis **must** use `maxmemory-policy noeviction` (or a dedicated instance/database for nonces); evicting nonce keys silently breaks replay protection.

### Encrypted Tier (Request Body Only)

- The request body is directly a Flattened JWE JSON object (`flattenedJweSchema`); there is no outer `nonce/requestId/responseKey` envelope and no JWE AAD.
- The protected header requires `alg=ECDH-ES`, `enc=A256GCM`, a server encryption `kid`, `v=2`, and `epk`. Compression (`zip`), unknown `crit`, unprotected headers, and multi-recipient forms are rejected; `maxDecompressedLength: 0` prevents decompression bombs; plaintext length is capped by `SECURE_CHANNEL_MAX_PLAINTEXT_BYTES`.
- Context binding (method, target, timestamp, nonce, signing kid, audience, and raw JWE bytes) comes from the mandatory outer request signature; encrypted endpoints reject unsigned requests.
- The guard replaces `req.body` with the decrypted plaintext payload so NestJS pipes validate the actual business body.
- Clients choose the server key using `activeKid` from discovery (cached for 60 seconds).

### Error Protocol

Errors use `application/problem+json` with a stable `code`, generic title/status, and a server-generated `requestId`; underlying cryptographic or storage exceptions are never exposed.

| HTTP Status | Error Code                   | Scenario                                                     |
| ----------- | ---------------------------- | ------------------------------------------------------------ |
| `401`       | `SIGNATURE_REQUIRED`         | Missing or structurally invalid signature headers             |
| `401`       | `SIGNATURE_INVALID`          | Unknown kid, HMAC mismatch, or replayed/already-used nonce    |
| `401`       | `SIGNATURE_EXPIRED`          | Timestamp outside the accepted window                        |
| `400`       | `INVALID_ENCRYPTED_REQUEST`  | Encrypted-tier JWE, protected header, or plaintext validation failure |
| `429`       | `RATE_LIMITED`               | Signed or sealed request quota exceeded                      |
| `503`       | `SECURE_CHANNEL_UNAVAILABLE` | Redis unavailable or command outcome uncertain               |
| `403`       | `HTTPS_REQUIRED`             | Production request did not arrive over HTTPS                 |
| `413`       | Handled by the body parser   | Request body exceeds `SECURE_CHANNEL_BODY_LIMIT`             |

## Configuration

`.env.example` contains configuration names and non-sensitive examples only. Real private keys and signing secrets are injected through an untracked local environment file or the deployment platform's secret manager.

| Environment Variable                 | Default or Example       | Description                                                              |
| ------------------------------------ | ------------------------ | ------------------------------------------------------------------------ |
| `NODE_ENV`                           | `development`            | Runtime environment                                                      |
| `PORT`                               | `3000`                   | HTTP listening port                                                      |
| `REDIS_URL`                          | `redis://127.0.0.1:6379` | Redis connection URL                                                     |
| `SECURE_CHANNEL_PRIVATE_KEYS_JSON`   | None                     | Current and previous P-256 private JWK set for request-body JWE          |
| `SECURE_CHANNEL_ACTIVE_KID`          | None                     | Active encryption key ID published as `activeKid`                        |
| `SECURE_CHANNEL_SIGNING_KEYS_JSON`   | None                     | HMAC signing key ring: JSON array of `{ kid, secret }` (secret ≥32 bytes Base64URL) |
| `SECURE_CHANNEL_AUDIENCE`            | `nest-secure-channel`    | Environment/purpose isolation identifier included in signatures          |
| `SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS` | `60000`               | Accepted timestamp skew; nonce TTL is derived as `2 × tolerance`         |
| `SECURE_CHANNEL_BODY_LIMIT`          | `64kb`                   | Outer JSON request body limit                                            |
| `SECURE_CHANNEL_MAX_PLAINTEXT_BYTES` | `16384`                  | Decrypted plaintext byte limit                                           |
| `SIGNED_LIMIT`                       | `60`                     | Signed-tier requests per tracked IP during the rate-limit window        |
| `SEALED_LIMIT`                       | `20`                     | Encrypted-tier requests per tracked IP during the rate-limit window     |
| `RATE_LIMIT_WINDOW_MS`               | `60000`                  | Shared rate-limit window                                                 |
| `TRUST_PROXY`                        | None                     | Actual proxy addresses or subnets, such as `loopback` in a controlled environment |

Startup must fail when:

- A private key is missing or malformed, or is not an EC P-256 key.
- A `kid` is duplicated or the active encryption `kid` does not exist.
- `SECURE_CHANNEL_SIGNING_KEYS_JSON` is missing, malformed, contains duplicate kids, or a secret decodes to fewer than 32 bytes.
- A tolerance, message size limit, or rate-limiting parameter is outside its allowed range.

No environment silently generates and uses an ephemeral master or signing key. Local key generation is always an explicit manual command.

## Local Development

### Prerequisites

- Node.js 20.19 or later (including current Node.js releases)
- pnpm 12 or later
- Redis 8 through Docker, an external `REDIS_URL`, or a local `redis-server` executable
- Docker is optional for e2e tests: Testcontainers is used when available, with an isolated local Redis process as the fallback

### Install and Configure

Copy the example environment file, generate local keys, and place the printed values in `.env`:

```bash
pnpm install
cp .env.example .env
pnpm key:generate
```

The key utility prints private key material, the server signing key ring, and Node client signing env hints to the terminal for local configuration only. Protect that output and never commit `.env`, private keys, signing secrets, certificates, or local logs.

### Start Redis and the Application

With Docker:

```bash
docker compose up -d redis
pnpm start:dev
```

Or point `REDIS_URL` at any reachable Redis 8 instance. To run the reference client in another terminal, configure its signing key:

```bash
export SECURE_CHANNEL_SIGNING_KID='<local-signing-kid>'
export SECURE_CHANNEL_SIGNING_SECRET='<local-signing-secret>'
pnpm client:exchange -- "Hello over the secure channel"
```

The client accepts HTTP only for explicit loopback development URLs. Set `SECURE_CHANNEL_URL` when the server is not listening on `http://127.0.0.1:3000`.

### Business Request Examples

With the server running and the signing env vars configured:

```bash
pnpm client:business
```

This command performs two complete business requests in sequence: encrypted-tier login followed by default signed-tier order creation. The client workflow is in `clients/node/business-examples.ts`, and the server-side demo logic is in `src/examples/business-example.service.ts` and `src/examples/channel-example.controller.ts`.

#### 1. Login (`encrypted` tier)

The login body is encrypted as a JWE using the discovery `activeKid` public key, then signed like every other request; the response is plaintext JSON:

```json
{
  "action": "login",
  "email": "changjunhao@meimiao.net",
  "password": "Life.like.summer.flowers"
}
```

After validating the demo credentials, the server returns a random `accessToken` valid for five minutes, `tokenType=Bearer`, and `expiresIn`. The CLI prints neither the password nor the access token.

#### 2. Create an Order (`signed` tier)

The second request uses the plaintext signed tier; the access token travels in `Authorization: Bearer <token>` and is not placed in the plaintext body:

```json
{
  "action": "create-order",
  "idempotencyKey": "4d4ba1a9-fcf6-45f0-a967-ced7e655f2d2",
  "amount": 12900,
  "currency": "CNY"
}
```

`amount` is expressed in minor currency units, so `12900` means 129.00 CNY. A successful response contains `orderId`, `status=created`, amount, currency, creation time, and `idempotentReplay`.

A one-time nonce only prevents replay of the same signed request. To retry order creation after an uncertain network outcome, build a new request (new timestamp/nonce/signature) while reusing the same `idempotencyKey` and business content. The demo service returns the original order ID with `idempotentReplay=true`; reusing the key with a different amount or currency returns `409 IDEMPOTENCY_CONFLICT`.

> **Demo boundaries**: Fixed credentials, sessions, and orders live in one process's memory, disappear on restart, and are not shared between instances. Production systems need real authentication, password hashing, persistent sessions or standard tokens, and database unique constraints plus transactions for business idempotency. Do not copy this in-memory implementation into production.

## Testing and Quality Checks

Existing scripts:

```bash
# Unit tests
pnpm test

# Watch mode
pnpm test:watch

# Coverage
pnpm test:cov

# End-to-end tests
pnpm run test:e2e

# Type checking
pnpm typecheck

# Format source, tests, client, and scripts
pnpm format

# Build
pnpm build

# Lint
pnpm lint
```

Integration tests use Testcontainers when Docker is available. Without Docker they start an isolated local `redis-server`; set `E2E_REDIS_URL` to use an external Redis instance instead. All variants execute the same real Redis paths.

> **Warning**: e2e tests flush the selected Redis database. `E2E_REDIS_URL` must point only to a dedicated, isolated test instance, never to a development or production database.

Full validation:

```bash
pnpm install --frozen-lockfile
pnpm typecheck
pnpm lint
pnpm test
pnpm run test:e2e
pnpm build
```

Integration and unit tests cover:

- A complete plaintext signed exchange using the real Node.js client, with plaintext response.
- Encrypted-tier login followed by signed-tier order creation with Authorization header and business idempotency.
- Discovery document containing public keys only (no `d`), accepted signing kids, and no signing secrets.
- Missing, malformed, and unknown signature headers returning stable problem codes.
- Tampered body/target requests rejected without consuming the nonce; replays rejected.
- At least 32 concurrent copies of the same signed request: exactly one succeeds.
- Timestamps outside the tolerance window rejected with `SIGNATURE_EXPIRED`.
- Signed GET requests covering query strings and empty-body digests.
- Encrypted tier rejecting unsigned and plaintext requests; decryption failure not consuming the nonce; replay rejected.
- Production HTTPS enforcement (`403 HTTPS_REQUIRED`).
- Separate `signed` and `sealed` rate limits returning `429`.
- Request bodies above the parser limit returning `413`.
- Two NestJS instances sharing Redis: cross-instance nonce consumption, concurrent 32-way race, shared rate limits, and `503` when Redis stops (no in-memory fallback).
- Existing `GET /` behavior unchanged; all e2e tests explicitly use `NodeAdapter`.

## Deployment and Key Rotation

### HTTPS, Proxies, and Deployment Requirements

Production environments must use a trusted reverse proxy or load balancer to provide:

- TLS 1.2/1.3.
- Valid certificates with automated renewal.
- HTTP-to-HTTPS redirects.
- HSTS.
- Edge request size and timeout limits.

The NestJS application port must not bypass the proxy and be exposed directly to the public network. `NodeAdapter`'s `trustProxy` option must contain only actual proxy addresses or subnets. Never trust every proxy unconditionally, and do not use numeric hop counts that `NodeAdapter` does not support.

Additional origin requirements for signature verification:

- Gateways/proxies must forward the raw request-target and raw JSON body bytes unchanged on protected routes; do not rewrite paths or re-serialize JSON bodies.
- `rawBody: true` is enabled in `src/main.ts` and test helpers so `req.rawBody` holds the exact bytes signed by clients.
- Clients need reasonably accurate clocks (NTP); requests outside the configured tolerance are rejected.
- Redis must use `maxmemory-policy noeviction` (or isolate nonce keys) so replay tokens are never evicted early.
- For browsers calling cross-origin APIs, allow headers `x-sc-kid`, `x-sc-timestamp`, `x-sc-nonce`, `x-sc-signature` and set a large `Access-Control-Max-Age` to amortize CORS preflight; same-origin calls have no extra preflight.
- Local development and tests may use HTTP only on explicitly configured loopback addresses.

### Key Rotation

Signing keys (HMAC):

1. Add the new `kid`/secret to `SECURE_CHANNEL_SIGNING_KEYS_JSON` on every instance while keeping the old key (ring capacity 4).
2. Distribute the new secret to clients and let them switch `kid`.
3. Wait at least `2 × SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS`.
4. Remove the old key and never reuse its `kid`. Emergency revocation is simply removing the key from the ring.

Encryption keys (request-body JWE):

1. Give every application instance the ability to decrypt with the new private key.
2. Publish a discovery document containing the new public key.
3. Switch the active `kid` to the new key.
4. Retain the old private key until in-flight requests have finished.
5. Remove the old private key and never reuse its `kid`.

### Logging and Caching

- Protected example responses set `Cache-Control: no-store`; discovery sets `Cache-Control: public, max-age=60`.
- Logs contain only request identifiers, event names, status codes, durations, and necessary non-sensitive `kid` values.
- Request bodies, response bodies, decrypted plaintext, signing secrets, private keys, nonces, and complete JWEs are never logged.
- Each application process reuses a single Redis client; never create a connection per request.
- Redis security commands keep `disableOfflineQueue` enabled to prevent non-idempotent commands from being replayed after reconnection.

## Project Layout

```text
nest-secure-channel/
├── clients/node/
│   ├── business-examples.ts
│   ├── exchange.ts
│   ├── secure-channel-client.ts
│   └── secure-channel-client.spec.ts
├── scripts/
│   └── generate-local-key.ts
├── src/
│   ├── config/
│   ├── examples/
│   │   ├── business-example.schemas.ts
│   │   ├── business-example.service.ts
│   │   ├── channel-example.controller.ts
│   │   └── business-example.service.spec.ts
│   ├── redis/
│   │   ├── redis.module.ts
│   │   ├── redis.service.ts
│   │   └── redis-throttler.storage.ts
│   ├── secure-channel/
│   │   ├── crypto/
│   │   │   ├── jwe-codec.service.ts
│   │   │   └── jwe-codec.service.spec.ts
│   │   ├── keys/
│   │   ├── policy/
│   │   │   ├── channel-tier.ts
│   │   │   └── channel-tier.decorator.ts
│   │   ├── replay/
│   │   │   ├── nonce.store.ts
│   │   │   ├── redis-nonce.store.ts
│   │   │   └── replay-protection.service.ts
│   │   ├── signing/
│   │   │   ├── signature.ts
│   │   │   ├── signing-key.service.ts
│   │   │   └── request-signature.service.ts
│   │   ├── channel-security.guard.ts
│   │   ├── secure-channel.controller.ts
│   │   ├── secure-channel.errors.ts
│   │   ├── secure-channel.filter.ts
│   │   ├── secure-channel.module.ts
│   │   ├── secure-channel.schemas.ts
│   │   ├── secure-channel.types.ts
│   │   └── secure-transport.guard.ts
│   ├── app.module.ts
│   └── main.ts
├── test/
│   ├── helpers/
│   ├── app.e2e-spec.ts
│   ├── secure-channel.e2e-spec.ts
│   └── secure-channel.multi-instance.e2e-spec.ts
├── .env.example
├── compose.yaml
└── package.json
```
