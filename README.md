# nest-secure-channel

A NestJS-based secure communication channel designed to provide standard JWE request and response encryption, cross-instance one-time nonce replay protection, and shared rate limiting on top of HTTPS.

The project is intended to validate and host a secure communication protocol. It does not invent custom cryptographic algorithms or present client-side encryption as absolute protection against packet capture or scraping.

> **Current status**: The secure channel, Node.js reference client, login and order-creation business examples, Redis-backed replay protection, and unit/integration test suites are implemented. The commands and protocol details below describe the current repository.

## Security Goals

The current release:

- Encrypt application requests and successful responses using Flattened JWE.
- Use `ECDH-ES`, `P-256`, and `A256GCM`, with `jose` handling the standard cryptographic details.
- Manage short-lived challenges with Redis TTLs and consume one-time nonces through an atomic Lua compare-and-delete operation.
- Bind the nonce, request ID, HTTP method, path, audience, and key thumbprints to the JWE AAD.
- Ensure that the same encrypted request reaches the business logic at most once in both single-instance and multi-instance deployments.
- Use shared Redis-backed rate limiting for challenge issuance and message submission.
- Provide a Node.js reference client and integration tests against a real Redis instance.

## Security Boundaries

Application-layer encryption can only increase the cost of packet capture, protocol reverse engineering, and automated scraping. It does not change the fact that the client must handle plaintext data.

- HTTPS authenticates the server and protects network transport; JWE is not a replacement for TLS.
- Anyone who controls the client runtime can still read data before encryption or after decryption, modify the code, or hook client functions.
- Scrapers can execute the normal client workflow, so replay protection is not equivalent to scraping prevention.
- JWE does not provide client authentication. Real applications still require authentication, authorization, quotas, and behavioral risk controls.
- Encryption does not hide traffic metadata such as IP addresses, timing, routes, or message sizes.
- Login and orders are demonstrations using fixed credentials and process memory, not a production authentication system or cross-instance business idempotency guarantee.

## Technology Stack

### Existing Foundation

- NestJS 12
- `@nestjs/platform-node` with `NodeAdapter`
- TypeScript 6, ESM, and NodeNext
- pnpm
- Vitest and Supertest

### Key Dependencies

| Dependency              | Purpose                                                         |
| ----------------------- | --------------------------------------------------------------- |
| `jose 6.x`              | Flattened JWE, JWK, JWKS, and JWK thumbprints                   |
| `redis 6.x`             | Challenge storage, atomic consumption, and shared rate limiting |
| `@nestjs/config`        | Environment configuration loading                               |
| `zod 4.x`               | Environment, envelope, and application payload validation       |
| `@nestjs/throttler`     | Route-level rate-limiting lifecycle                             |
| `helmet`                | Baseline HTTP security headers                                  |
| `tsx`                   | Local TypeScript client and key utility execution               |
| `@testcontainers/redis` | Integration tests against a real Redis instance                 |

The project does not introduce `node-rsa`, `crypto-js`, or a custom RSA/AES construction. It does not maintain a second HPKE implementation in parallel.

## Architecture

```text
Node.js Client                         NestJS Server
      │                                      │
      │  GET /v1/secure-channel/keys          │
      │──────────────────────────────────────>│
      │             Public JWKS                │
      │<──────────────────────────────────────│
      │                                      │
      │  POST /v1/secure-channel/challenges   │
      │──────────────────────────────────────>│
      │                        Redis SET NX PX │
      │                                      │
      │       nonce, expiresAt, kid            │
      │<──────────────────────────────────────│
      │                                      │
      │ Generate request ID and one-time       │
      │ response key pair                      │
      │ Build AAD and create request JWE       │
      │                                      │
      │  POST /v1/secure-channel/messages     │
      │──────────────────────────────────────>│
      │                                      │
      │         Challenge precheck             │
      │         Authenticated JWE decryption   │
      │         AAD and payload validation     │
      │         Atomic Redis Lua nonce use     │
      │         Execute business logic once    │
      │         Encrypt response with          │
      │         the response public key        │
      │                                      │
      │              Response Flattened JWE    │
      │<──────────────────────────────────────│
      │                                      │
      │ Decrypt with the response private key  │
      │ and verify the response context        │
```

## Protocol Specification

### HTTP Endpoints

| Method | Path                            | Description                                                                             |
| ------ | ------------------------------- | --------------------------------------------------------------------------------------- |
| `GET`  | `/v1/secure-channel/keys`       | Return the public JWKS for keys that are still accepted; short-lived caching is allowed |
| `POST` | `/v1/secure-channel/challenges` | Create a short-lived one-time challenge; responses must not be cached                   |
| `POST` | `/v1/secure-channel/messages`   | Submit an encrypted envelope; successful responses contain a new Flattened JWE          |

Challenges use `POST` because issuance creates a stateful Redis record. The initial message route is fixed and does not accept query parameters, avoiding URL normalization differences.

### Random Values and Expiration

- The nonce is a 32-byte random value generated by `node:crypto` and encoded with Base64URL.
- Redis keys use the SHA-256 digest of the nonce rather than the plaintext nonce.
- The request ID is a client-generated random value of at least 16 bytes, encoded with Base64URL.
- The default challenge TTL is 60 seconds, with a configurable maximum of 120 seconds. Redis TTL is authoritative, and challenges cannot be renewed.
- The nonce is used only for replay protection and must never be used as an AES-GCM IV.
- CEKs, ephemeral ECDH keys, and IVs are all generated by `jose`.

### Request Envelope

The outer JSON object contains exactly:

| Field         | Description                                                            |
| ------------- | ---------------------------------------------------------------------- |
| `nonce`       | The one-time nonce issued by the server                                |
| `requestId`   | The random ID generated by the client for this request                 |
| `responseKey` | The P-256 response public JWK generated by the client for this request |
| `jwe`         | The Flattened JWE JSON encrypted with the server public key            |

The `responseKey` must contain public fields only. Its private key remains in the memory of the current client invocation and is never written to disk, cookies, or persistent storage.

The request JWE protected header contains exactly:

- `alg=ECDH-ES`
- `enc=A256GCM`
- The server `kid`
- The protocol version

JWE compression, unknown `crit` headers, unprotected application headers, and multi-recipient forms are forbidden.

### Request AAD

The request AAD is the UTF-8 JSON encoding of the following fixed-order array:

```text
[
  'nest-secure-channel/request',
  1,
  audience,
  nonce,
  requestId,
  'POST',
  '/v1/secure-channel/messages',
  serverKid,
  responseKeyThumbprint
]
```

The server reconstructs the expected AAD from the challenge record, actual route, and envelope. After authenticated JWE decryption, it must compare the returned `additionalAuthenticatedData` byte-for-byte with the expected value before validating the plaintext schema.

Before decryption, outer envelope fields are used only for candidate key lookup and inexpensive prechecks. They are not treated as trusted data.

### Response Encryption

The ephemeral `epk` generated inside the request JWE cannot be reused to encrypt the response because the client does not possess the private key corresponding to that internal ephemeral key.

Instead, the server performs an independent `ECDH-ES + A256GCM` encryption using the one-time `responseKey` bound to the request through AAD. The response AAD is:

```text
[
  'nest-secure-channel/response',
  1,
  audience,
  nonce,
  requestId,
  'POST',
  '/v1/secure-channel/messages'
]
```

The client decrypts the response with the private response key for that invocation and verifies the algorithm, AAD, nonce, and request ID. Requests and responses do not reuse CEKs or IVs, and no custom key derivation rules are introduced.

### Replay Protection Pipeline

Message processing must follow this single sequence:

```text
Body/schema precheck
  → Challenge precheck
  → Authenticated JWE decryption
  → AAD and payload validation
  → Atomic Redis Lua nonce consumption
  → Business logic executed at most once
  → New response JWE
```

Key constraints:

- Invalid ciphertext, incorrect AAD, or an invalid payload does not consume the challenge.
- Only the instance that successfully consumes the nonce atomically may execute the business operation.
- The nonce is consumed before business side effects and is never restored after a business failure.
- Redis failures or uncertain consumption outcomes return `503`; there is no in-memory fallback and no blind retry.
- Real business operations with side effects require a separate idempotency key. A one-time nonce is not a long-term idempotency mechanism.

### Error Protocol

Secure channel errors use `application/problem+json` and return a stable error code, a generic description, and a server request ID. Underlying JOSE exceptions are never exposed.

| HTTP Status | Error Code                   | Scenario                                                     |
| ----------- | ---------------------------- | ------------------------------------------------------------ |
| `400`       | `INVALID_ENVELOPE`           | Invalid outer structure or fields                            |
| `400`       | `INVALID_ENCRYPTED_REQUEST`  | JWE, AAD, or context authentication failure                  |
| `400`       | `CHALLENGE_INVALID`          | Missing, expired, consumed, or context-mismatched challenge  |
| `413`       | Handled by the body parser   | Request body exceeds the configured limit                    |
| `429`       | `RATE_LIMITED`               | Challenge or message request quota exceeded                  |
| `503`       | `SECURE_CHANNEL_UNAVAILABLE` | Redis is unavailable or the consumption outcome is uncertain |
| `403`       | `HTTPS_REQUIRED`             | Production request did not arrive over HTTPS                 |

## Configuration

The `.env.example` file contains configuration names and non-sensitive examples only. Real private keys are injected through an untracked local environment file or the deployment platform's secret manager.

| Environment Variable                 | Default or Example       | Description                                                                       |
| ------------------------------------ | ------------------------ | --------------------------------------------------------------------------------- |
| `NODE_ENV`                           | `development`            | Runtime environment                                                               |
| `PORT`                               | `3000`                   | HTTP listening port                                                               |
| `REDIS_URL`                          | `redis://127.0.0.1:6379` | Redis connection URL                                                              |
| `SECURE_CHANNEL_PRIVATE_KEYS_JSON`   | None                     | Current and previous P-256 private JWK set                                        |
| `SECURE_CHANNEL_ACTIVE_KID`          | None                     | Active key ID used for newly issued challenges                                    |
| `SECURE_CHANNEL_AUDIENCE`            | `nest-secure-channel`    | Environment and purpose isolation identifier                                      |
| `SECURE_CHANNEL_CHALLENGE_TTL_MS`    | `60000`                  | Challenge TTL, capped at `120000`                                                 |
| `SECURE_CHANNEL_BODY_LIMIT`          | `64kb`                   | Outer JSON request body limit                                                     |
| `SECURE_CHANNEL_MAX_PLAINTEXT_BYTES` | `16384`                  | Decrypted plaintext limit in bytes                                                |
| `CHALLENGE_LIMIT`                    | `10`                     | Challenge requests per tracked IP during the rate-limit window                    |
| `MESSAGE_LIMIT`                      | `20`                     | Message requests per tracked IP during the rate-limit window                      |
| `RATE_LIMIT_WINDOW_MS`               | `60000`                  | Shared rate-limit window                                                          |
| `TRUST_PROXY`                        | None                     | Actual proxy addresses or subnets, such as `loopback` in a controlled environment |

Rate limits use Redis-backed named buckets and IPv6 `/64` aggregation. Tune them for real workloads and NAT scenarios rather than treating client-supplied device identifiers as trusted identities.

Startup must fail when:

- A private key is missing or malformed.
- A key is not an EC P-256 key.
- A `kid` is duplicated or the active `kid` does not exist.
- A TTL, message size limit, or rate-limiting parameter is outside its allowed range.

No environment silently generates and uses an ephemeral master key. Local key generation is always an explicit manual command.

## Local Development

### Prerequisites

- Node.js 20.19 or later (including current Node.js releases)
- pnpm 12 or later
- Redis 8 through Docker, an external `REDIS_URL`, or a local `redis-server` executable
- Docker is optional for e2e tests: Testcontainers is used when available, with an isolated local Redis process as the fallback

### Install and Configure

Copy the example environment file, generate a local key, and place the printed key settings in `.env`:

```bash
pnpm install
cp .env.example .env
pnpm key:generate
```

The key utility prints private key material to the terminal for local configuration only. Protect that output and never commit `.env`, private keys, certificates, or local logs.

### Start Redis and the Application

With Docker:

```bash
docker compose up -d redis
pnpm start:dev
```

Or point `REDIS_URL` at any reachable Redis 8 instance. To run the reference client in another terminal:

```bash
pnpm client:exchange -- "Hello over the secure channel"
```

The client accepts HTTP only for explicit loopback development URLs. Set `SECURE_CHANNEL_URL` when the server is not listening on `http://127.0.0.1:3000`.

Stop Docker-managed Redis with `docker compose down`.

### Business Request Examples

With the server running, execute:

```bash
pnpm client:business
```

This command performs two complete encrypted business requests in sequence: login followed by order creation. The client workflow is in `clients/node/business-examples.ts`, and the server-side demo logic is in `src/examples/business-example.service.ts`.

#### 1. Login

Login reuses the demo email and password from the original “Password Encryption Scheme” article, but no longer manually splits RSA tokens, AES-encrypted passwords, and timestamps. The entire business object is encrypted as JWE plaintext, while HTTPS remains mandatory:

```json
{
  "action": "login",
  "email": "changjunhao@meimiao.net",
  "password": "Life.like.summer.flowers"
}
```

After validating the demo credentials, the server returns a random `accessToken` valid for five minutes, `tokenType=Bearer`, and `expiresIn`. The CLI prints neither the password nor the access token.

#### 2. Create an Order

The second request uses the token decrypted from the login response and carries an independent UUID idempotency key:

```json
{
  "action": "create-order",
  "accessToken": "<token from the login response>",
  "idempotencyKey": "4d4ba1a9-fcf6-45f0-a967-ced7e655f2d2",
  "amount": 12900,
  "currency": "CNY"
}
```

`amount` is expressed in minor currency units, so `12900` means 129.00 CNY. A successful response contains `orderId`, `status=created`, amount, currency, creation time, and `idempotentReplay`.

A one-time nonce only prevents replay of the same JWE. To retry order creation after an uncertain network outcome, obtain a new challenge and encrypt a new request while reusing the same `idempotencyKey` and business content. The demo service returns the original order ID with `idempotentReplay=true`; reusing the key with a different amount or currency returns `409 IDEMPOTENCY_CONFLICT`.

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

Integration tests use Testcontainers when Docker is available. Without Docker they start an isolated local `redis-server`; set `E2E_REDIS_URL` to use an external Redis instance instead. All variants execute the same real Redis and Lua paths.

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

Integration tests cover:

- A complete bidirectional JWE exchange using the real Node.js client.
- Login and order-creation requests using real JWE encryption and response decryption.
- Retrying an order with a new challenge and the same business idempotency key returning the same order.
- Sequential replay of the same JWE, with only the first request succeeding.
- At least 32 concurrent replay requests, with exactly one success and exactly one business handler invocation.
- Two NestJS instances sharing Redis while still allowing the nonce to be consumed only once.
- Rejection of expired challenges, incorrect contexts, and modified ciphertext, AAD, or tags.
- Invalid requests not consuming valid challenges.
- Redis disconnections returning `503`, with no in-memory fallback path.
- Challenge and message rate limits returning `429`.
- Public JWKS responses containing no private fields such as `d`.
- Logs containing no plaintext, nonces, complete JWEs, private keys, or raw cryptographic exceptions.
- Every e2e test explicitly using `NodeAdapter` to avoid accidentally falling back to Express.
- The existing `GET /` behavior remaining unchanged.

## Deployment and Key Rotation

### HTTPS and Proxies

Production environments must use a trusted reverse proxy or load balancer to provide:

- TLS 1.2/1.3.
- Valid certificates with automated renewal.
- HTTP-to-HTTPS redirects.
- HSTS.
- Edge request size and timeout limits.

The NestJS application port must not bypass the proxy and be exposed directly to the public network. `NodeAdapter`'s `trustProxy` option must contain only actual proxy addresses or subnets. Never trust every proxy unconditionally, and do not use the numeric hop counts that `NodeAdapter` does not support.

Local development and tests may use HTTP only on explicitly configured loopback addresses.

### Key Rotation

The rotation sequence is fixed:

1. Give every application instance the ability to decrypt with the new private key.
2. Publish a JWKS containing the new public key.
3. Switch newly issued challenges to the new active `kid`.
4. Retain the old private key until the maximum old challenge TTL and all in-flight requests have expired.
5. Remove the old private key and never reuse its `kid`.

Emergency revocation may intentionally invalidate unconsumed challenges, but a revoked key must never remain trusted.

### Logging and Caching

- Challenge and message responses set `Cache-Control: no-store`.
- Logs contain only request IDs, event names, status codes, durations, and necessary non-sensitive `kid` values.
- Request bodies, response bodies, decrypted plaintext, private keys, nonces, and complete JWEs are never logged.
- Each application process reuses a single Redis client; never create a connection per request.
- Redis security commands disable the offline queue to prevent non-idempotent commands from being sent again after reconnection.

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
│   │   └── business-example.service.ts
│   ├── redis/
│   │   ├── redis.module.ts
│   │   ├── redis.service.ts
│   │   └── redis-throttler.storage.ts
│   ├── secure-channel/
│   │   ├── challenge/
│   │   ├── crypto/
│   │   ├── keys/
│   │   ├── secure-channel.controller.ts
│   │   ├── secure-channel.errors.ts
│   │   ├── secure-channel.filter.ts
│   │   ├── secure-channel.module.ts
│   │   ├── secure-channel.schemas.ts
│   │   ├── secure-channel.service.ts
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
