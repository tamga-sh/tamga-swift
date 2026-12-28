# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`tamga-swift` is the official Swift SDK for Tamga, with Objective-C interoperability — license
activation and offline verification for macOS, iOS and Linux. It reimplements Tamga's cryptographic
verification logic natively in Swift (apple/swift-crypto) — the same architecture as
`tamga-python`/`tamga-go`/`tamga-js`/`tamga-dotnet` — so divergence from the Rust reference
implementation in the crypto sections is a real interop bug, not a style choice. The
protocol/feature spec this SDK is built against — every field name, endpoint, and enum value comes
from it — is the Tamga API protocol specification, which is not published; public-facing docs must
point at <https://tamga.sh> instead.

**Current state: complete.** `Sources/Tamga/Crypto/` (ML-DSA-87, AES-256-GCM, HKDF-SHA256),
`Checkout/`, `ProofV3.swift`, signed validation replies, and the HTTP surface
(`TamgaClient`'s 35 methods, `Transport`, `AuthTransport`, the JSON:API error model,
`EntitlementCache`, both heartbeat schedulers, and the full `Policy` struct) are all implemented
and tested against an 80% line-coverage gate. (The method count read "31"
before this was recounted mechanically at `git grep -c '^    public func ' Sources/Tamga/TamgaClient*.swift`;
it was 32 on the previous release and three artifact reads were added on top.)

Deliberately **not** wrapped: a machine's `group`/`owner` sub-resources
(`GET|PATCH /machines/{id}/{group,owner}`), which return `groups` and `users` resource types this
SDK models nowhere else and which are an admin-console concern; and artifact **writes**
(`artifact.create`/`update`/`delete`), which are absent from `Role::LicenseToken` — publishing is
an operator action, not a client one.

Artifact **read and download** are now wrapped. `artifact.read` was always in
`Role::LicenseToken` (`shared/authz/mod.rs:264`) — list and show were reachable and simply
unwrapped. Only **download** was blocked: `artifact.download` appeared in no role's default list
and `download_artifact` had no route. `tamga-api@e6d317b` adds that one permission line
(`shared/authz/mod.rs:265`) and routes the handler. The previous entry here — that download `403`s
for every client because no role grants the action — was true when written and is now stale; see
the artifact bullet under "Endpoint notes".

The normative description of the network surface is `../docs/api-client-contract.md`, derived from
`tamga-go`. Behavioural changes to `TamgaClient`/`Transport` should update that document too, or
the fleet drifts apart again.

**Three CI jobs must pass: macOS, iOS, and Linux.** The package is no longer Apple-only.

Until 2026-08-12 this package instead bound to `tamga-c` (the Rust reference implementation) via a
C FFI boundary and a `TamgaCore` binary target, mirroring `tamga-java`'s JNI approach — deliberately
replaced with the native reimplementation above. See "Why native, not bound to tamga-c" below for
the full rationale; the old XCFramework/binary-target CI machinery this section and "Critical
Dependency Notes" used to describe is gone, not just out of date.

## Crypto Architecture

**ML-DSA-87 (FIPS 204, pure, hedged) is the only signature scheme**, matching tamga-api's
cryptography policy (its `docs/sdk.md` and `docs/ml-dsa-signing-migration-plan.md`). Ed25519,
ECDSA and RSA were removed, with no fallback and no legacy mode; do not add one back. The
operations, and what backs each one in `Sources/Tamga/Crypto/`:

1. ML-DSA-87 verify (licence files, machine files, offline proofs, signed validation replies) —
   `Crypto`'s `MLDSA87.PublicKey(rawRepresentation:).isValidSignature(_:for:context:)`, wrapped by
   `MlDsa87.swift`.
2. AES-256-GCM open (license/machine file decrypt) — `Crypto`'s `AES.GCM`.
3. HKDF-SHA256 derive (both file types' decrypt key derivation, with different salt/info per
   type — see the GOTCHAS section) — `Crypto`'s `HKDF<SHA256>`.
4. SHA-384 (the `kid`: first 8 bytes over the SPKI DER, lower-case hex) and SHA-512 (the
   `content_digest` of a signed reply).

**Context strings are part of the signature and are chosen by the API, never by the file.**
`MlDsa87.Context`: `tamga/license-file/v1`, `tamga/machine-file/v1`, `tamga/offline-proof/v3`,
`tamga/validation-response/v1`. `LicenseFile`/`MachineFile` hard-code their own kind, and `parse`
requires the matching `BEGIN` label, so a relabelled file fails (the label is unsigned). The
context goes to `MLDSA87` as FIPS 204 frames it (`0x00 ‖ len ‖ ctx ‖ M`). **Never emulate a
context by prepending it to the message** on a platform whose API lacks the parameter: such a
platform cannot verify Tamga signatures, and that must be reported, not papered over. The context
does not cover the unsigned `alg`; `OfflineFileAlgorithm` pins it to the two exact strings.

**Key and signature shapes are checked before the library sees them.** Public key: exactly the
2614-byte SPKI whose first 22 bytes are `30820a32300b060960864801650304031303820a2100`, the rest
being the 2592-byte raw key (`MlDsa87.rawPublicKey(fromSPKI:)`). Signature: exactly 4627 bytes.

**Platforms: macOS 26 / iOS 26, or Linux.** On Apple platforms swift-crypto's `Crypto` is
`@_exported import CryptoKit`, and CryptoKit's `MLDSA87` is `@available(iOS 26, macOS 26, …)`.
There is no other ML-DSA path for an earlier Apple OS, which is why the deployment target is 26
and tvOS/watchOS/visionOS are not declared (untested). On Linux swift-crypto supplies `MLDSA87`
from its bundled BoringSSL with the same API, context parameter included. `CryptoExtras` is no
longer a dependency (it only supplied RSA).

**swift-crypto is pinned to 5.2.0+ (swift-tools-version 6.2), and the floor is not cosmetic.** The
4.x line never received the X25519 (GHSA-rch3-xxjq-365j) and Scrypt (GHSA-c24m-vphm-p22w) fixes,
which landed in 5.1.2; this SDK uses neither, but do not relax the pin. Tools 6.2 is also the first
`PackageDescription` with `.macOS(.v26)`/`.iOS(.v26)`.

**ML-DSA signing is randomised**, so the shared vectors under `Tests/TamgaTests/Fixtures/Vectors/`
(copied byte for byte from tamga-api `tests/fixtures/`, currently at tamga-api commit `908f22c`) are verify-only: never assert that a
signature this repo produced equals one in them. Tests sign with `TestMlDsaKey` (fresh keys).

**Everything else is hand-rolled, idiomatic Swift.** HTTP transport goes on `URLSession` behind
the `HTTPRequestPerforming` protocol — no crypto library is used for networking, JSON:API decoding,
or the public client API surface.

## Why native, not bound to tamga-c

Both `tamga-swift` and `tamga-java` originally planned to bind to `tamga-c`'s Rust reference
implementation for these 4 operations, and **both pivoted to native reimplementation on
2026-08-12** — this file previously claimed tamga-java still binds via JNI, which has not been true
since that date (see `tamga-java/CLAUDE.md`'s "Why native, not bound to tamga-c"). Binding remains a
legitimate design with a real tradeoff, so this section exists to record why it was dropped rather
than let a future contributor "fix" one architecture back into the other:

- **The original tamga-c-binding design's own stated rationale** (still true in the abstract):
  binding to one audited reference implementation avoids maintaining and
  security-auditing N independent reimplementations of the same signature/encryption logic. A
  cross-repo audit of this SDK family found that risk was NOT hypothetical: the same ECDSA
  curve-confusion bug was independently present in 3 of 5 from-scratch reimplementations at the
  time (ECDSA has since been removed).
- **The reason it was replaced here anyway**: the binding architecture's cross-platform build/CI
  cost turned out to be substantial in practice for this specific repo — the XCFramework
  assembly/distribution pipeline and Xcode-version/iOS-Simulator-runtime CI matching (see
  `.github/workflows/ci.yml`'s git history for the full account) were a recurring source of CI
  failures unrelated to the SDK's own correctness. Native CryptoKit/Security-framework code has none
  of that: no binary target, no XCFramework, no FFI boundary, no version-pairing to get right.
- **The mitigation for the reintroduced reimplementation risk**: the shared cross-SDK vectors
  (including the `wrong_context` set), plus mandatory adversarial security review before any
  crypto-path change merges — the
  SDK family's standard defense against exactly this risk class, applied here deliberately rather
  than assumed away.

## Target Architecture

```
tamga-swift/
├── Package.swift                — SPM manifest: 4 targets, no binary target
├── Sources/
│   ├── Tamga/                    — public Swift API
│   │   ├── TamgaClient.swift     — top-level client, split across TamgaClient+*.swift extensions
│   │   │                            (+Machines, +Entitlements, +Reads, +Reactivation,
│   │   │                             +Releases, +Health)
│   │   ├── Transport.swift       — HTTPRequestPerforming seam, URL/auth/headers, 429 retry
│   │   ├── Transport+Helpers.swift — the pure half: version sanitizing, path encoding, backoff
│   │   ├── AuthTransport.swift   — the seven auth forms
│   │   ├── EntitlementCache.swift, HeartbeatScheduler.swift — actors
│   │   ├── Errors.swift          — TamgaError (API) and TamgaCheckoutError (offline)
│   │   ├── APIErrorCodes.swift   — TamgaAPIErrorCode constants + limit-code normalization
│   │   ├── ProofV3.swift         — MachineProof.verifyV3: offline proof verify
│   │   ├── ResponseSigning.swift, SignedEnvelope.swift — signed validation replies (body envelope)
│   │   ├── Crypto/                — MlDsa87, AesGcm, Hkdf — see "Crypto Architecture" above
│   │   ├── Models/                — License, Machine, Component, MachineProcess, Entitlement,
│   │   │                             Policy, Release, HealthStatus, Scope, ValidationCode/Meta,
│   │   │                             Page (keyset) + OffsetPage (machines only), requests/results
│   │   └── Checkout/               — LicenseFile, MachineFile, OfflineFileAlgorithm, PemEnvelope,
│   │                                 SigningKey(+Selection) (PEM parse/verify/decrypt)
│   ├── TamgaTesting/             — TEST-ONLY product: TestSigningKey + signed-artefact builders
│   └── TamgaObjC/                — thin Objective-C interop wrapper over Tamga
├── Tests/TamgaTests/             — Swift Testing (import Testing, NOT XCTest)
├── Tests/TamgaTestingTests/      — TamgaTesting through the public API only (no @testable)
├── Scripts/check-coverage.sh     — hand-written 80% line-coverage gate for CI
└── .github/workflows/
    ├── ci.yml                    — swiftlint + swift test + coverage (macOS), xcodebuild test
    │                                 (iOS), swift build/test (Linux, swift:6.2-jammy)
    └── release.yml               — release-please only; no binary-asset publish step (see that file's header comment)
```

**`TamgaTesting` is a test-only product, and must stay one.** It is the public ML-DSA-87 signer
(`TestSigningKey`) plus builders for licence/machine files, `v3.` proofs and signed validation replies,
so an integrator's tests can produce what the server would (the FIPS 204 context strings make a
general-purpose signer unusable). Rules: `Tamga` never depends on it (the dependency points one way);
it reaches `MlDsa87`, `Hkdf`, `AesGcmCipher` and `Base64URL` through `package` access (never
`@testable`, which would not build in release), so the signer and the verifier share one set of
constants; it never imports a foreign private key; nothing prints key material; every public
symbol's doc comment says test-only. Its tests live in `Tests/TamgaTestingTests` and use the public
API only, apart from the one assertion that its contexts equal the verifier's. Wire-format changes
to a signed format mean changing the builder too.

`tamga-web`-equivalent: there is no server here. `Tamga` is the library target apps link against;
`TamgaObjC` is a thin wrapper for Objective-C-only consumers, not a separate implementation.

## Dev Commands

```bash
swift build                # Build all targets
swift test                 # Run TamgaTests (Swift Testing, not XCTest)
swift test --enable-code-coverage    # As CI runs it, before the coverage gate
swiftlint lint --strict    # As CI runs it — warnings fail under --strict
swift format .             # If/when swift-format is adopted (not yet wired)
```

There is no `just`-style task runner in this repo — SPM's own subcommands are the whole toolchain.
`Scripts/check-coverage.sh` is not meant to be run standalone during normal dev; it expects
`llvm-cov export -summary-only` JSON piped in, exactly as CI invokes it.

**First-time setup**: none needed beyond a normal Swift toolchain. `swift build`/`swift test` work
immediately on a fresh checkout — no sibling repo, no binary target, no local-dev override to apply.

## GOTCHAS — from the Tamga API protocol specification's "Known Server-Side Gaps"

These are real, verified discrepancies between what the server *appears* to support and what it
actually does. Building this SDK's UX around the wrong side of any of these will either silently
no-op or advertise a guarantee the server doesn't enforce. Only the gaps relevant to this SDK's
scope (license validation, checkout, machine management, offline proof) are listed — the
specification covers the full set, including analytics/EE items that don't touch this SDK at all.

- **The auto-update endpoint works, and its `204` means two things.** `GET
  /releases/actions/upgrade` routes to a live handler and is **public** (optional auth); it is
  wrapped as `checkForUpgrade`. Four query parameters are REQUIRED — `product` (the product
  **UUID**, not its code), `platform`, `filetype`, `version` — and axum's plain `Query` extractor
  rejects a missing one with a **plain-text 400**, not a JSON:API error document, so the code
  degrades to the synthetic `UNKNOWN`. Optional: `constraint` (omitting it defaults to patch-only
  `~x.y.z`, not "any newer") and `channel` (omitting it matches **every** channel including
  `alpha`/`dev`). `204 No Content` is returned both when there is no newer release and when there
  IS one the licence is not entitled to — deliberately, so a denial cannot leak "a newer version
  exists but you cannot have it". Never report it as "up to date"; `UpgradeCheckResult` names the
  case `.noneAvailable` for that reason. A **suspended** licence gets `403` instead, before the
  204 branch.
- **Artifacts are readable and downloadable with a licence key, and the download does NOT stream
  bytes.** Only `artifact.download` was ever missing — `artifact.read` has been in
  `Role::LicenseToken` throughout (`shared/authz/mod.rs:264`), so list and show were reachable and
  merely unwrapped, while download had neither the permission (`:265`, added by
  `tamga-api@e6d317b`) nor a route. Three routes: `GET /releases/{release_id}/artifacts` (keyset, real `(created_at, id)`
  seek, so `synthesizeCursor` is sound here unlike for entitlements), `GET /artifacts/{id}`, and
  `GET /artifacts/{id}/actions/download`. Three things to keep straight:
  1. **The download answers `303 See Other`** to a presigned storage URL by default, so
     `downloadArtifact` sends `?redirect=false` and gets the resource back with `redirectUrl`
     populated instead — no 3xx is generated at all, which holds whatever `HTTPRequestPerforming`
     a caller injected. The `URLSession` layer refuses redirects anyway
     (`SessionPolicyDelegate.urlSession(_:task:willPerformHTTPRedirection:…)` →
     `completionHandler(nil)`), verified against a real socket for `303` specifically with the
     target asserted to have accepted zero connections. **Do not restate the folk rule that a
     redirect leaks `Authorization` — measured here, it does not.** With the refusal disabled,
     URLSession rebuilds the follow-up without the original `Authorization`, cross-origin *and*
     same-origin, and `.queryParameter` is displaced by the target's own query string.
     `.sessionCookie` is the sole leak: a manually-set `Cookie` header, `httpShouldSetCookies`
     false, nothing strips it, arrived at another origin intact. The regression test uses that
     form for exactly this reason. Fleet-wide the leaking credential differs by runtime
     (URLSession and .NET `HttpClient` strip `Authorization` on both hops; fetch strips it
     cross-origin only; a directly-set `Cookie` forwards on all three), so refusing outright is
     the only policy not contingent on the platform.
     `redirectUrl`'s scheme is validated to `http`/`https` + host before it becomes
     `ArtifactDownload.url` — `URL(string:)` accepts `file:`, `javascript:`, `data:`, bare paths
     and `C:\...`, and does not normalise the scheme's case. The returned URL must be fetched with **no** credentials and
     not through `Transport` — a real artifact routinely exceeds the 32 MiB response cap.
  2. **`ArtifactAttributes` is `rename_all = "camelCase"` AND carries explicit
     `#[serde(rename = "created")]`/`"updated"`** (`artifacts/serializer.rs:20,34-37`). So the wire
     is `redirectUrl` but `created`/`updated` — **not** `createdAt`/`updatedAt`. The shared decoder's
     `.convertFromSnakeCase` leaves every one of those alone, so `ArtifactAttributes` declares no
     `CodingKeys`; adding them would compare a snake_case `stringValue` against the already-converted
     key and decode `nil`, which is the bug `MachineAttributes` shipped. Measured side effect of
     leaving them off: `redirect_url` decodes too, so a server-side rename either way is a non-event.
  3. A bad `ttl` answers `PRESIGN_TTL_INVALID` (`artifacts/service.rs:33`), **not** the
     `TTL_INVALID` the two checkout routes use (`check_out_license.rs:48`,
     `check_out_machine.rs:50`). Both are exposed as `TamgaAPIErrorCode` constants; a handler
     written against one will not match the other.
  4. **A `403` on download is not necessarily an auth misconfiguration.** The handler runs
     `releases::service::enforce_release_access` after the permission check, so the product's
     distribution strategy, licence suspension, licence expiry under the policy's
     `expirationStrategy`, and release entitlement each answer `403` to a caller that does hold
     `artifact.download`. Listing does **not** apply that gate (`list_artifacts` calls
     `require_read` only), so a listable artifact is not necessarily a downloadable one.
- **`/v1/health` must be called anonymously, and the reason is a middleware ordering bug-shaped
  behaviour.** `require_authentication` (`auth/require_auth.rs:120-127`) resolves the request's
  credential with `?` **before** it uses the `is_public_route` result it computed one line earlier,
  so a resolution *error* rejects a public route. Whether resolution runs at all on a path with no
  `{account_id}` depends on the mode: multiplayer short-circuits to `Ok(None)`
  (`auth/context.rs:293-297`), but **singleplayer is `#[default]`** (`config.rs:11-12`) and takes
  the account id from configuration, so the lookup runs for every path — and a licence key under a
  default policy returns `Err(401 LICENSE_NOT_ALLOWED)` (`auth/license_lookup.rs:83-84`). Sending a
  credential would therefore break the probe for exactly the callers it exists to help.
  `Transport.RouteScope.publicRoot` encodes this; do not "fix" it into sending auth for
  consistency with the fleet contract's §2.
- **`GET /policies/{id}` is unreachable under licence-key auth; `GET /licenses/{id}/policy` is not.**
  The first asks for `policy.read`, which is absent from `Role::LicenseToken`'s permission set
  (`authz/mod.rs:236-261`); the second asks for `license.read`, which is present. Both are wrapped
  (`getPolicy`, `getLicensePolicy`) and each one's doc points at the other. Do not collapse them.
- **Nothing licence-scopes the licence and machine routes.** `require_license_scope` is called
  only from the four validate/checkout handlers. `GET /licenses/{id}` returns `attributes.key` in
  cleartext and gates only on `license.read`; the machine routes gate on `machine.read`/`.update`/
  `.delete`, all of which `Role::LicenseToken` holds by default. So a licence key can read any
  licence in the account (key included) and update or delete any machine in it. Filed upstream —
  do not write docs implying that surface is scoped, and do not try to "fix" it client-side.
- **The machine collection is OFFSET-paginated; its sub-collections are not.** `GET /machines`
  emits `meta.page{number,size,total,totalPages}` and takes `page[number]`/`page[size]` (aliases
  `page`/`limit`). `GET /machines/{id}/components` and `/processes` take bare `limit` plus
  `page[after]` and emit no `meta` at all. Do not unify them. `GET /machines` has **no fingerprint
  filter** — `filter[q]` is `%term%` ILIKE across `name`/`hostname`/`fingerprint`, truncated at
  200 chars; multi-value filters are comma-joined inside one value, because a repeated key
  silently collapses to its last occurrence.
- **A machine resource carries no `relationships`.** `Machine` models `licenseId` and `policyId`
  (flat attributes the server has signed since 2026-09-06) and every verify entry point requires
  them (see "Machine ids are required everywhere" below). No
  serializer in the API emits a relationships block. So nothing client-side can tell which licence a
  machine belongs to from a plain API resource,
  which is why `reactivateMachine`'s fingerprint lookup is licence-scoped in the query
  (`filter[license]`) and, since the API patch, prefers the `meta.machineId` a same-licence `409`
  carries, and why `Scope(fingerprint:)` is the only membership check available.
- **The process reaper is dead code.** No server job deletes a process row, ever, and processes
  count against `policy.max_processes`. `deleteProcess` / `ProcessHeartbeatScheduler.stopAndDelete`
  are the only things that clean up.
- **Auth IS enforced server-side, and license-key auth is off by default.** The old "no auth is
  enforced" note was false. `Authorization: License <key>` only authenticates when the license's
  policy sets `authentication_strategy` to `LICENSE` or `MIXED`; the column defaults to `'TOKEN'`,
  and `NONE` behaves like `TOKEN` at that gate. Against a default policy every license-key call
  fails `401 LICENSE_NOT_ALLOWED` — a policy configuration precondition, not a retryable auth
  failure. Separately, an expired license still authenticates under three of the four expiration
  strategies and only fails `401 LICENSE_EXPIRED` under `REVOKE_ACCESS`.
- **19 of 24 `ValidationCode` values are reachable.** Model all 24 with lenient/unknown-value
  decoding, but don't build UI/UX around the 5 that are declared and never emitted (`BANNED`,
  `COMPONENTS_SCOPE_MISMATCH`, `CHECKSUM_SCOPE_MISMATCH`, `VERSION_SCOPE_MISMATCH`, and
  `NOT_FOUND` which surfaces as an HTTP 404 instead of this code). `HEARTBEAT_NOT_STARTED`/
  `HEARTBEAT_DEAD` are emitted by the fingerprint scope under `require_heartbeat` and
  `TOO_MANY_USERS` by all three validate routes since the API patch; none joins the rollback set.
- **`Scope`: six fields enforced, two that break the call.** `product`/`policy`/`user`/
  `environment` were always enforced; `entitlements` and `fingerprint` now genuinely are.
  `entitlements` takes entitlement **codes** (not the attach/detach UUIDs), compared
  case-insensitively after de-duplication, satisfied by direct *and* policy-inherited rows, and an
  empty array asserts nothing. `fingerprint` matches any machine row on the license regardless of
  heartbeat status. `version` and `checksum` are worse than ignored: either one present makes the
  server reject the **whole validate call** with `422 SCOPE_NOT_SUPPORTED`, so `Scope.requestValue`
  no longer emits them. Do not add a typed `SCOPE_NOT_SUPPORTED` case to `TamgaError` — the enum is
  public and exhaustive; map it through `.api` and `TamgaAPIErrorCode`.
- **429 handling covers seven safe `POST` actions, not five.** `429 TOO_MANY_REQUESTS` is live
  server-side. `Transport` parses `Retry-After` and caps it, backs off with jittered exponential
  delays, and scopes auto-retry to `GET` plus `validate`, `validate-key`, `check-in`, `check-out`,
  `ping`, `ping-heartbeat` and `reset-heartbeat`. The last two were wrongly excluded: both are bare
  idempotent state writes, the rate limiter buckets per route pattern (so a whole fleet shares one
  `ping-heartbeat` budget and throttles itself), and a dropped heartbeat pushes the machine past
  its window.
  Creates stay excluded — retrying one risks a duplicate resource and a burnt seat.
- **Machine creation enforces limits too, and which check fires is the policy's choice.** The
  create-time check runs through the overage strategy: under `NO_OVERAGE` an over-limit `POST
  /machines` is refused `422` with `MACHINE_LIMIT_EXCEEDED`/`CORE_LIMIT_EXCEEDED`/
  `MEMORY_LIMIT_EXCEEDED`/`DISK_LIMIT_EXCEEDED`, while under `ALLOW_ACCESS`/`ALLOW_1_25X_OVERAGE`
  it succeeds and the limit surfaces at validate time as `TOO_MANY_*`/`TOO_MUCH_*`.
  `activateMachine` must handle **both**: normalize the create-time code onto the `ValidationCode`
  vocabulary and throw `.machineOverLimit` with no rollback (no row was written), and keep the
  create→validate→delete rollback for the overage path.
- **Machine `memory` and `disk` are MEGABYTES, not bytes.** Reporting 16 GB as `17179869184`
  inflates the license's `machines_memory_count` by 1,048,576× and trips `MEMORY_LIMIT_EXCEEDED`
  on the next activation against that license.
- **`page[after]` is inert on `/licenses/{id}/entitlements`.** The listing unions direct and
  policy-inherited rows, so the server dropped the keyset predicate and accepts the parameter only
  for wire compatibility — a cursor loop refetches page one forever. `listEntitlements` must
  return `nextCursor: nil` unconditionally and must not send the parameter. `limit` clamps to 100,
  which is a hard ceiling: a license with more than 100 effective entitlements cannot be enumerated
  in full. `/machines/{id}/components` is different — keyset works there, don't "fix" it.
- **Omitting `limit` truncates silently at 25.** Nested list routes emit neither `meta.page` nor
  `links`, so page fullness is the only pagination signal and it can't be read without knowing the
  page size that was requested. Always send an explicit `limit`.
- **Quick-validate DOES touch the license — unless the request carries `Origin`.** The doc comment
  used to claim the opposite. `GET /licenses/{id}/actions/validate` writes `last_validated_at` on
  every call except when an `Origin` header is present, and the response is byte-identical either
  way. It has no `skip_touch`; the only side-effect-free route is `POST validate` with
  `meta.skip_touch: true`. A proxy injecting `Origin` silently disables the write, which keeps a
  license reporting `INACTIVE` and the check-in-overdue worker firing forever.
- **`resetHeartbeat` and `generateOfflineProof` always 403 under a license key.** Both are gated on
  the caller's *role* (admin/developer/product/environment token), not on a permission, and a
  license-scoped credential is in neither set — `generateOfflineProof` despite holding the
  `machine.proofs.generate` permission. Don't present either as a recovery path to an embedded
  client.
- **`expiration_strategy` has four values and `authentication_strategy` has four.**
  `RESTRICT_ACCESS` (default), `MAINTAIN_ACCESS`, `ALLOW_ACCESS`, `REVOKE_ACCESS`; and `TOKEN`
  (default), `LICENSE`, `MIXED`, `NONE`. `REVOKE_ACCESS` and `NONE` were both missing here. See
  `Models/Policy.swift`'s `ExpirationStrategy`/`AuthenticationStrategy` constants.
- **Don't set the SDK's default timeout to the server's.** The server's `TimeoutLayer` is 30s; an
  equal client deadline races it and usually wins, throwing away the server's `504` and the
  `x-request-id` that is the only correlation handle for a slow-request report.
- **`Tamga-Environment` is implemented** (EE on the server). Set it with the `environment:` argument
  of `TamgaClient`; it is never sent to the presigned download host.
- **The session-cookie `Origin` must equal the server's `TAMGA_CONSOLE_ORIGIN`** (default
  `https://console.tamga.sh`); `defaultPortalOrigin` keeps its public name.
- **Verified download and installation identity (tamga-api plan 22).** `ArtifactFetching.swift`,
  `ArtifactVerification.swift`, `TamgaClient+VerifiedDownload.swift` check size and checksum while
  streaming and refuse redirects. `InstallationIdentity.swift`, `HeartbeatSequence.swift`,
  `TamgaClient+HeartbeatSequence.swift` carry the `tamga-install-v1` identity and the heartbeat
  sequence. The server detects clones by sequence conflicts, not by the boot value; processes that
  share one identity must share its storage under a lock of their own (the SDK does not hold a
  cross-process lock across load, ping and save). `CLONE_DETECTED` is `ValidationCode.cloneDetected`.
- **Legacy policy strings may still arrive from an older server.** Before the server's plan 22
  (migration 081) a fresh policy's `overage_strategy` was the literal `"DENY_ACCESS"` and
  `heartbeat_resurrection_strategy` could be `"NO_RESURRECTION"`, neither a real variant; the
  server treated both as "no restriction" (`NO_OVERAGE`/`NO_REVIVE`). A current server stores and
  defaults to the real values and answers `422` for the legacy overage spellings. Decoders here
  must still not crash on the old strings, and must not invent enum cases for them.
- **The machine heartbeat window is policy-driven; only the process window is hardcoded.** The
  machine window is `policy.heartbeat_duration`, with 600s as the fallback for a null column —
  `Policy::effective_heartbeat_duration_secs` and the cull job's `COALESCE(p.heartbeat_duration,
  600)` agree on that, and `heartbeat_status`/`next_heartbeat_at` are both computed from it. The
  process heartbeat window really is a hardcoded 30s, with no resurrection grace period at all.
  `HeartbeatScheduler.window`/`defaultInterval` are still sized against the 600s fallback, but
  `HeartbeatScheduler.sizedToPolicy(client:machineId:licenseId:)` now reads the window off
  `getLicensePolicy` and sizes the interval from it — that is the right default on any policy that
  sets a shorter window. No field carries the window outright, and `Machine.nextHeartbeatAt` only
  half-substitutes: `create`, `ping-heartbeat`, `reset-heartbeat` and **`PATCH`** return the
  written row without the policy join, so there it is `last_heartbeat_at + 600s` whatever the
  policy says, while `GET /machines/{id}`, the machine list, check-out and offline-proof all derive
  it from the policy. Two responses for the same machine can disagree; do not size an interval
  from it. ⚠️ **Both schedulers floor the interval at one second** (`flooredInterval`), which is a
  bound on the request rate rather than the non-positive guard it replaced — `Task.sleep` honours a
  sub-second delay exactly, so `0.001` really does issue ~665 pings a second, and a guard that
  clamps `0` while passing `0.001` bounds nothing. Do **not** narrow it back. The floor costs
  nothing a policy can express, because liveness is judged on *truncated* whole seconds:
  `heartbeat_status_within` compares `(now - last).num_seconds() <= window_secs` and
  `num_seconds()` truncates, so a machine first reads `DEAD` at `window_secs + 1` and every window
  carries a free second. Do not restate that pessimistically as "DEAD once age passes the window" —
  that reading makes a 1s window look unserveable at a 1s ping when it has 2s of slack. What the
  floor does cost is the divisor's two-losses promise (window 3 agrees, 2 keeps one spare, 1 keeps
  none), and the window no interval can hold is **`0`**, not `1`. Because `0` is unholdable at any
  rate, `interval(forWindowSeconds:)` substitutes the 600s fallback **window** for a non-positive
  one *before* dividing — same `.dead` verdict, 200× fewer requests than flooring the divided `0`
  to 1s would give. Keep `windowSeconds(for:)` faithful regardless; reporting the window and
  scheduling against it are different jobs. Do not add a window-aware floor to chase `0`; the
  table in `HeartbeatFloorTests` and its standing caveat are the record.
- **`DEAD` is not reachable from a ping.** Every write route returns a status that cannot be it:
  `ping-heartbeat` sets `last_heartbeat_at = NOW()` and `heartbeat_status_within` then measures
  `Utc::now() - last_heartbeat_at` against the window (`machines/model.rs:124-146`), so it is always
  `ALIVE` or `RESURRECTED`; `reset-heartbeat` nulls the column and `POST /machines` never sets it,
  so both are `NOT_STARTED`; `validate` (`licenses/model.rs:201`) now constructs
  `ValidationCode::HeartbeatDead` too, under `scope.fingerprint` with `policy.require_heartbeat`
  set, judging the matched machine's stored `last_heartbeat_at` — a ping's own write-then-derive
  path above still cannot produce it. `DEAD` is served from
  anything that reads the stored row: `check-out`, `generate-offline-proof`, and now
  `GET /machines/{id}` and `GET /machines`, all wrapped here. **`PATCH /machines/{id}` is the
  counterexample to the route-shaped version of this rule** — it is a write, but it never touches
  `last_heartbeat_at`, so it judges an untouched timestamp and can answer `DEAD`. State the rule as
  *what the response was built from*, never as a list of write routes. Do not write a `DEAD` branch
  against a ping response — it is unreachable — and do not delete the enum case or the field.
- **`DEAD` would not mean the row was culled either, and on a default policy nothing is ever
  culled.** `require_heartbeat` defaults to `FALSE`, the cull job early-returns for any policy that
  does not set it, and `Machine::heartbeat_status*` never consults the flag at all — it derives
  `DEAD` purely from `last_heartbeat_at` against the window. So a machine reads `DEAD` *forever*
  while its row and its seat are still there, and a ping against it succeeds and revives it: the
  update is a bare `SET last_heartbeat_at = NOW()` with no resurrection check. State the rule
  positively: a scheduler must not stop on *any* status, expected or not. The only terminal signal
  from a ping is a `404 NOT_FOUND`, and re-activation should hang off that
  (`TamgaError.isNotFound`). Do not reintroduce the old "DEAD means re-activate, don't keep
  pinging" guidance; it is the bug `tamga-python` shipped.
- **Both file types derive their AES key with HKDF-SHA256, but never with the same parameters.**
  License file: `salt = "tamga:license-file-key-v1"`, `ikm = <license key>`,
  `info = "license-file"`. Machine file: `salt = "tamga:machine-file-key-v1"`,
  `ikm = <license key>`, `info = <fingerprint>`. Both live in `Crypto/Hkdf.swift`; don't let the
  two paths bleed into each other, and don't reintroduce the pre-v2 license-file transform (raw
  key bytes zero-padded to 32). That transform and the `NaiveKey` type implementing it were
  deleted, not deprecated, so no caller can silently opt back into the weaker derivation.
- **Offline MACHINE files: `alg` is matched exactly, and `enc` has its own framing.** `alg` is
  `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87` (`OfflineFileAlgorithm`), never substring-matched:
  it is NOT covered by the signature (nor by the context), so every byte of it is attacker-chosen on
  a file that otherwise verifies. An encrypted machine file's `enc` is
  `"<nonce_b64>.<cipher_b64>"` — two SEPARATELY base64'd halves, from
  `FieldEncryption::encrypt` — not one blob with a 12-byte nonce on the front. (The server's own
  doc comment at `machine_file.rs` still says `base64(nonce‖ciphertext‖tag)` and contradicts the
  code twenty lines below it; that stale comment is why all eight SDKs implemented the same wrong
  thing. Trust the code.) LICENSE files really are the single-blob form — `encode_license_file`
  does not go through `FieldEncryption` — so `EncryptedPayloadDecryptor` keeps both readers and
  they are not interchangeable. **Whether that misreading was an ACTIVE failure depended on the
  language's base64 decoder, and Swift is on the failing side.** Both halves are a multiple of 4
  characters, so a lenient decoder drops the `.`, decodes the concatenation as one stream, and
  reconstructs `nonce ‖ ciphertext ‖ tag` byte-for-byte — the old 12-byte slice then lands
  correctly by accident, which is what happens in CPython and Node. `Data(base64Encoded:)` is
  strict unless given `.ignoreUnknownCharacters`, and no call site here passes it, so every
  encrypted machine file failed outright with "enc is not valid base64". Do not add that option to
  "be forgiving": it would quietly restore the wrong reading.
  `MachineFileServerFixtureAdversarialTests.dotSeparatedEncIsNotAcceptedAsPlainBase64` is the
  standing guard on that. And the signed payload carries `meta` claims, so `exp` is enforced
  with the SAME `LicenseFile.clockSkewToleranceSeconds`; a missing `exp` is legitimate and means
  the checkout carried no `ttl`. Verify, then split, then decode, then decrypt — never decode
  attacker-controlled bytes before the signature has passed.
- **Never read unverified bytes to label a failure.** Key-set verification
  (`SigningKeySelection.resolve`, `MachineProof.verifyV3`) tries every usable key and, when none
  verifies, throws `TamgaSigningKeyError.signatureVerificationFailed(available:)` with the set's own
  kids. Do not bring back an "unknown signing key" error that decodes the payload to find its `kid`.
  `listSigningKeys()` drops an entry whose served `id` is not the kid computed from its SPKI.
- **Strict JSON and bounded clocks.** Certificates, payloads, proof payloads and envelopes go
  through `StrictJSON` (no duplicate members, no `NaN`/`Infinity`, no out-of-range number) before
  any decoder; do not swap it for `JSONSerialization`, which keeps the last duplicate on Linux.
  `OfflineChecks.validateClock` bounds `now` to 0 … `latestClock` so `now ± skew` cannot overflow,
  and a negative `maxAge` is `.invalidArgument`; only `.unlimited` disables the proof age check.
  Numbers are judged over their bytes (decimal magnitude; `Double` only at 10^308), and strings
  are built with `String(validating:as:)`, which keeps a leading U+FEFF.
- **Empty credentials are mismatches.** An empty licence key on a plain `.lic` or an empty
  fingerprint on a plain `.machine` must throw the mismatch error, never skip the compare
  (`LicenseFile.verifiedPayload`, `MachineFile+Binding.swift`). Key status is an allowlist:
  `isLive` is `status == "active" && retired == nil`, `isRetired` is `!isLive`, and
  `listSigningKeys()` leaves a missing status empty (not live). Never default it to active.
- **Offline license files are ML-DSA-87 only.** `alg` must be `base64+ml-dsa-87` or
  `aes-256-gcm+ml-dsa-87`, the payload must carry signed `meta` claims (`iat`/`exp`/`jti`/`kid`),
  and `exp` is enforced with a 60-second clock-skew tolerance
  (`LicenseFile.clockSkewToleranceSeconds`). Files from older servers (`…+ed25519+v2`, …) are
  rejected outright with no fallback. An expiry outside the signed bytes would make a trial file
  cryptographically valid forever.
- **The licence- and machine-file signature covers the base64 *string bytes* of `enc`, not its
  decoded bytes.** This is the single most common implementation bug across every Tamga SDK. See
  the `// CRITICAL:` comment in `Sources/Tamga/Checkout/LicenseFile.swift`.

## 2026-11 security hardening

Contract: `../docs/plans/2026-11-30-security-hardening/` (`00-common-contract.md`, `tamga-swift.md`,
`vectors/`). What it changed here, and the rules that must not be undone:

- **Binding.** `License` carries `policyId`/`productId`/…/`entitlements`, `Machine` carries
  `licenseId`/`policyId`/…; verified results expose `rawPayload`. A verified `.lic` must carry
  `product_id` and `policy_id`. `LicenseVerifyOptions`/`MachineVerifyOptions` hold the policy; the
  default is `enforceLicenseState: true`. Plain `.lic` ↔ licence key and plain `.machine` ↔
  fingerprint are compared in constant time, always. `iat` > now + 60 s is `fileNotYetValid`.
- **Order of checks** (`LicenseFile.verifiedPayload`): signature, encryption requirement, decrypt,
  shape, key compare, **product/policy**, `exp`/`iat`, state, entitlements. Steps 1–6 never expose
  the verified licence or claims; only file-`exp`, `licenseExpired` and `licenseSuspended` carry
  them (revised 2026-12-01: product/policy used to come after the time checks). Entitlement codes
  match byte for byte.
- **Online.** `validateByKey(_:scope:)` sends a top-level `scope`. `TamgaClient(productId:)` pins
  `scope.product`; `assertScope` flips a reply whose own licence contradicts the scope. Every
  non-`VALID` activation verdict except `HEARTBEAT_NOT_STARTED` deletes the machine it created and
  throws `activationRejected(code:detail:)`; a failed delete is `activationRollbackFailed` (carries
  both). `reactivateMachine` never deletes a machine that predates the call. `assertScope` is
  fail-closed: an absent `product_id`/`policy_id` under a scope is a mismatch. `quickValidate` is
  flat and cannot be scope-checked: pinned clients use `validateById`.
- **Signed replies** (`ResponseSigning.swift`, `SignedEnvelope.swift`): verified once, in
  `Transport`, for the three validation routes only, and only on `2xx`. The signed reply is the
  body envelope `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}`,
  parsed strictly (no extra/duplicate member, also after escape decoding; string leaves only);
  `Transport.sendWithStatus` returns the decoded inner `body`, so decoders never see the envelope.
  There are no signature headers and content-coding is allowed (the signature is in the body).
  The signature is verified only with the live (`isLive`) key whose computed `kid` equals
  `keyid`, under context `tamga/validation-response/v1`; the digest is `sha-512`. The inner body
  must be strict JSON (`StrictJSON`), checked at the `(skew)` step. Failures name their step in parentheses
  (`(envelope)`, `(form)`, `(nonce)`, `(content_digest)`, `(signature)`, `(skew)`). The request body is serialised once (`OrderedJSON`, fixed member order,
  never `Dictionary` iteration) and `request.httpBody` is both hashed and sent; a body means the
  5-component reply with a `"content-digest";req` base line, no body means the 4-component form,
  and the other is invalid. The request digest is recomputed, never read from the reply. The local
  clock is never used (`created` vs the signed `meta.ts`, or the top-level `ts` when flat).
- **Machine ids are required everywhere.** `license_id` and `policy_id` must be present on every
  verified `.machine` at every verify entry point (stand-alone, with-claims, key-set, pair helper):
  absent is `.offlineFileFormat`, never a pass. tamga-api's `MachineResource` has signed both since
  2026-09-06 (commit 748edba, read in a local tamga-api checkout), so older files are refused and
  must be checked out again. The 3 server-minted ML-DSA-87 fixtures in
  `Tests/TamgaTests/Fixtures/MachineFiles/` carry the ids (provenance in that folder's
  `PROVENANCE.md`); there is no seam that skips the id
  requirement. `MachineIdsRequiredTests` uses a test-signed file with the real attribute set.

## Hardware fingerprints (1.6.0)

Contract: `../docs/plans/2026-12-02-hardware-fingerprint/` (README, `vectors/`). Code is in
`Sources/Tamga/Hardware/`: one reader per platform (`PlatformReader+macOS.swift` IOKit,
`PlatformReader+iOS.swift` `identifierForVendor`, `PlatformReader+Linux.swift`) and
`LinuxFileReader`, which holds the Linux logic under an injectable root and is deliberately not gated
on `os(Linux)` so its fixture tests run on macOS too. Rules that must not be undone:

- No subprocess, no `PATH` lookup, no disk cache, no raw value in `description` or any error.
- `os-machine-id` is refused unless `allowOsInstallIds`; a pin cannot bypass that (`invalidOptions`).
- `metadata.fingerprint` is reserved. `createMachine` stamps `{"scheme": "custom"}` for a plain string
  and `{scheme, source, strength}` for a detected one, and throws
  `HardwareFingerprintMetadataError.reservedKey` before any request if the caller holds the key.
  Stamping lives in `CreateMachineOptions.requestBody()` and `FingerprintOrigin`, so the string
  initialiser stays non-throwing and source-compatible.
- The vectors are copied in, never generated here; do not write a parser from a reading of the contract.

- **The server rates the fingerprint; the SDK only reads the rating** (`tamga-api` 0.5.2). A machine
  carries `fingerprint_scheme`, `fingerprint_source`, `fingerprint_strength` and
  `fingerprint_below_minimum`; a policy carries `fingerprint_min_strength`; `GET /machines` takes
  `filter[fingerprint_strength]` (CSV). `ServerFingerprintStrength` (`Models/Machine.swift`) is the
  **server's** spelling (`HARDWARE`, `HARDWARE_WEAK`, `OS_INSTALL`, `CUSTOM`, `UNREPORTED` plus
  `.unknown(String)`), and is not `FingerprintStrength` (the lower-case label this SDK *claims* in
  `metadata.fingerprint`; the server ignores that claim and rates from the source). The name is
  `Server...` only because `FingerprintStrength` is already public API; do not merge the two. The
  wire attributes are decoded as raw strings/optionals in `MachineAttributes`/`PolicyAttributes` so an
  older server, and a `.machine` issued before it, keep decoding as `.unreported` / `nil` / `false`,
  and an unknown level never fails the whole resource. There is no ordering on the type on purpose:
  `fingerprintBelowMinimum` is the server's verdict against the policy's *current* minimum, and it
  only flags, never refuses. The proof and machine-file signatures cover the raw payload bytes (the
  signed `enc` string), not a re-encoded `MachineAttributes`, so adding fields cannot change what
  verifies. `ListMachinesOptions.fingerprintStrengths` is a settable property, not an `init`
  parameter, so the public initialiser's signature did not change (the API-diff tool flags a changed
  one).

## Offline activation (module 21)

`Sources/Tamga/Offline/` and `docs/plans/21-offline-activation.md` (+ `.amendments.md`) in tamga-api are the spec; `docs/sdk.md` section 19 is the wire contract. The public surface is `OfflineActivator` (synchronous, `Mutex`-guarded), `OfflineConfig`, `OfflineStateBackend` (+ `OfflineMemoryStateBackend`, `OfflineFileStateBackend`), `OfflineStateDirectory`, `OfflineRequest`, `OfflineStatus`, `OfflineReceipt`, `VerifiedOffline` and `TamgaOfflineError`.

- **`TamgaOfflineError` is separate from `TamgaCheckoutError` on purpose** (the latter is a public exhaustive enum: a new case is a source break). Offline rules throw the former; the licence/machine-file checks inside a bundle pass through as the latter.
- **Order is the security property.** `OfflineBundle.open` verifies the ML-DSA-87 signature (context `tamga/offline-bundle/v1`) over the exact `enc` bytes before anything inside is decoded, and every failure up to and including shape is the payload-free `.bundleInvalid`. `importBundle` then runs: tombstone, pending request (live: not older than 30 days, not more than 300 s in the future), nonce/digest, installed-bundle rules, issue-time skew, pair verification, atomic store. Do not reorder.
- **State record** (`OfflineStateRecord`, `OfflineStateSealer`): AES-256-GCM, key = HKDF over licence key, account, product, fingerprint; AAD `tamga-offline-state/v1`. Its JSON layout is private to this SDK. It stops third parties, not the licence holder (README states the residual).
- **Receipts** are a list (max 16); one older than 7 days is re-minted when shown (A21). Pending activate/renew requests are never re-minted. A successful `importBundle` of an activate or renew bundle removes the receipts of that bundle's `machine_id` inside its own exclusive write (A40): the device is in service again. A test that wants several receipts to coexist must activate a different `machineId` each time (`OfflineFixture.activate(machineId:)`). A receipt the server refused for good (404, non-retryable 4xx) is cleared with `clearDeactivationReceipt(jti:)` (A45).
- **Default state file** is `offline-state-swift-v1.bin` (A43, per SDK; `OfflineFileStateBackend.fileName`, pinned by a test). The lock file is still `offline-state.lock`. Key derivation and AAD are unchanged.
- **Local error names** (A47): `requestTooLarge` is `OFFLINE_REQUEST_TOO_LARGE`, `invalidConfiguration` is `OFFLINE_CONFIG_INVALID`; neither is ever the server's wire code `OFFLINE_REQUEST_INVALID`.
- **File backend**: tamper checks use the opened handle only (`O_NOFOLLOW|O_NONBLOCK`, `fstat`), never an earlier `lstat`: a concurrent legitimate rename-over must not read as tampering (A22).
- **Vectors** in `Tests/TamgaTests/Fixtures/Offline/` are copies (`PROVENANCE.md` records source commits and hashes; `OfflineVectorProvenanceTests` pins them). Never regenerate; ML-DSA signing is randomised so they are verify-only. `server-minted/` is vendored from tamga-rust, byte for byte.
- `TamgaTesting` builds bundles: `TestSigningKey.offlineBundle(TestOfflineBundleSpec(request:))`.
- Lint gotchas met here: `nesting` (types nest one level: use the snake-case key strategy instead of nested `CodingKeys`), `large_tuple` (more than 2 members), `optional_data_string_conversion`.

## Testing

- Swift Testing (`import Testing`), **not XCTest** — this is a deliberate convention for this
  package (current idiom for Swift 5.9+/6), not a stopgap. New tests must use `@Test`/`@Suite`
  and `#expect`, not `XCTestCase`/`XCTAssert`.
- CI gates on 80% line coverage via `swift test --enable-code-coverage` →
  `xcrun llvm-cov export -summary-only` → `Scripts/check-coverage.sh`. Run the same pipeline
  locally before pushing if you're unsure a change clears the bar — see that script's header
  comment for the exact invocation.
- Three CI jobs must all pass: `swift test` on macOS, `xcodebuild test` against a fresh iOS
  Simulator device on iOS, and `swift build`/`swift test` in a `swift:6.2-jammy` container on
  Linux. The device is created at run time from whichever runtime matches the
  pinned Xcode's own default Simulator SDK (see `ci.yml`'s "Create an iOS Simulator device" step) —
  not a hardcoded device name, which proved unreliable across GitHub's runner pool. The coverage
  gate lives only in the macOS job, not the iOS one — they're intentionally not double-gated on the
  same threshold.
- Every `Tamga` type that touches the network sits behind the `HTTPRequestPerforming` protocol, and
  tests inject `MockPerformer` (`Tests/TamgaTests/Support/`). Deliberately NOT a `MockURLProtocol`
  harness: `URLProtocol` registration is unreliable on swift-corelibs-foundation and would make the
  suite Apple-only. Do not hit live network from unit tests. There is no FFI boundary to mock anymore — `Crypto/` calls
  swift-crypto directly, and its own tests use real (test-generated) keys and signatures
  rather than mocking the crypto itself; see `Tests/TamgaTests/Support/` for the shared fixture
  helpers (`TestMlDsaKey`, `CheckoutFixture`, `SignedFileBuilder`, `VectorFixture`).

## Critical Dependency Notes

- **SPM has no central package registry for this SDK** — unlike `tamga-python` (PyPI) or
  `tamga-js` (npm), there is no name-collision concern and no publish step. The git tag *is* the
  release; `release.yml` (release-please only) is the entire release surface.
- **ML-DSA-87 is `Crypto`'s `MLDSA87`** (CryptoKit on Apple from OS 26, BoringSSL on Linux) — see
  "Crypto Architecture" above, including why the deployment target is 26 and the swift-crypto 5.x
  floor is load-bearing.
- **`MachineAttributes` must not declare explicit snake_case `CodingKeys`.** The shared decoder
  applies `.convertFromSnakeCase`, so the two cancel: the strategy rewrites `heartbeat_status` to
  `heartbeatStatus`, lookup compares that against a CodingKey whose stringValue is
  `heartbeat_status`, matches nothing, and decodes nil. Every machine silently came back
  `.notStarted` with null timestamps. See `MachineAttributesTests`.
- **Path segments are percent-encoded by hand in `Transport`.** `URL.appendPathComponent` leaves
  both slashes and dot-segments intact, so an id of `../../evil` reached a different endpoint.
  Dots are unreserved, so escaping alone does not neutralize an all-dots segment; those get their
  dots encoded explicitly.

## Branch & Commit Convention

Branches: `feat/*`, `fix/*`, `chore/*`, `refactor/*`, `docs/*`
Commits: [Conventional Commits](https://www.conventionalcommits.org/) format (`feat: …`, `fix: …`,
etc.) — `release-please` (release-type: `simple`) parses these directly to drive
`CHANGELOG.md` and version bumps. A commit that doesn't follow the convention is invisible to the
release automation, not just a style nit.
