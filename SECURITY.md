# Security Policy

## Scope

`tamga-swift` implements Tamga's offline verification cryptography natively in Swift, on
[apple/swift-crypto](https://github.com/apple/swift-crypto) — one code path across macOS, iOS and
Linux, and no C FFI. On Apple platforms `Crypto` forwards to CryptoKit; on Linux it is backed by
swift-crypto's bundled BoringSSL. The only signature scheme is **ML-DSA-87** (FIPS 204, pure,
hedged), through the `MLDSA87` type both provide with the same context-taking API. CryptoKit has
it only from macOS 26 / iOS 26, which is why those are the minimum platforms: there is no ML-DSA
path for an earlier Apple OS, and the SDK will not fall back to another algorithm. swift-crypto is
pinned to `5.2.0+` (which needs a Swift 6.2 toolchain): every 4.x release is affected by advisories
fixed only on 5.x (GHSA-rch3-xxjq-365j and GHSA-c24m-vphm-p22w, in X25519 and Scrypt, neither of
which this SDK uses). See `CLAUDE.md`'s "Crypto Architecture" section for the full rationale. The
highest-risk code lives in:

- [`Sources/Tamga/Crypto/`](Sources/Tamga/Crypto/) — ML-DSA-87 verification (`MlDsa87.swift`), AES-256-GCM and HKDF-SHA256.
- [`Sources/Tamga/Checkout/`](Sources/Tamga/Checkout/) — `.lic`/`.machine` file parse/verify/decrypt.
- [`Sources/Tamga/ProofV3.swift`](Sources/Tamga/ProofV3.swift) — offline proof verification.
- [`Sources/Tamga/ResponseSigning.swift`](Sources/Tamga/ResponseSigning.swift) and
  [`Sources/Tamga/SignedEnvelope.swift`](Sources/Tamga/SignedEnvelope.swift) — signed validation replies.

The HTTP surface is **in** scope, and this section used to say the opposite. `TamgaClient`,
`Transport` and the JSON:API error model were empty placeholders when this policy was written;
they are now implemented and tested — 31 client methods, auth, 429 retry, `EntitlementCache`, the
heartbeat schedulers. Reports about `Transport`'s URL construction and path escaping, auth header
and query-parameter handling, retry behaviour, or response decoding are all in scope — not just
"files and strings the caller already holds".

Two properties of that surface are **server-side** and are documented rather than fixed here, so
please do not report them against this repository:

- `GET /licenses/{id}` and `GET /licenses/{id}/policy` apply no licence-scope confinement, and the
  licence resource carries `attributes.key` in cleartext. A licence token holding `license.read` —
  which is its default — can read any licence in the same account, key included.
- No machine route applies a licence-scope check either, and a licence token's defaults include
  `machine.read`, `machine.update` and `machine.delete`. So a licence key can update or delete any
  machine in the account.

Both are filed upstream. `getLicense(_:)`, `updateMachine(_:options:)` and `deleteMachine(_:)`
say so in their own doc comments; nothing in this SDK describes that surface as scoped.

## ML-DSA-87 signatures (compatibility warning)

As of 1.8.0 this SDK verifies ML-DSA-87 only, matching the server, which replaced its earlier
schemes because every elliptic curve falls to a quantum computer (NIST IR 8547 deprecates ECDSA
after 2030). **There is no fallback and no legacy mode.** Files, proofs and replies signed by an
older server are refused:

- a `.lic` or `.machine` file whose `alg` is not exactly `base64+ml-dsa-87` or
  `aes-256-gcm+ml-dsa-87` (`Sources/Tamga/Checkout/OfflineFileAlgorithm.swift`);
- a licence `scheme` other than `ML_DSA_87_SIGN` or unset (`.schemeNotSupported`);
- an offline proof that is not `v3.` (`Sources/Tamga/ProofV3.swift::verifyV3`);
- a signed reply that is not the ML-DSA-87 body envelope (`Sources/Tamga/ResponseSigning.swift`).

Re-embed the account's `mlDsa87PublicKey` (base64 of the 2614-byte SPKI DER) and check out again
any file you cached. Each file still carries signed `meta` claims (`iat`, `exp`, `jti`, `kid`) and
a payload without them is refused: an expiry that lived only in the JSON:API envelope would leave a
24-hour trial file cryptographically valid forever.

## Supported Versions

The current release series is 1.x. The two most recent minor versions receive security patches;
older ones do not. The exact latest tag is on the
[releases page](https://github.com/tamga-sh/tamga-swift/releases) — naming it here has gone stale
once already.

## Reporting a Vulnerability

**Do not open a public GitHub issue for a suspected security vulnerability.**

Report it privately via GitHub's [private vulnerability reporting](https://github.com/tamga-sh/tamga-swift/security/advisories/new)
feature on this repository. Include:

- The affected file(s)/function(s) and, if possible, a minimal reproduction.
- Whether the issue is a verification bypass (a forged `.lic`/`.machine` file
  or offline proof that this SDK would incorrectly accept as valid), an
  information leak, a denial-of-service via malformed/adversarial input, or
  something else.
- The version (git commit or tagged release) you tested against.

You should receive an initial response within 5 business days. Confirmed
vulnerabilities will be fixed in a private branch and disclosed via a GitHub
Security Advisory alongside the patched release; we will credit reporters
who wish to be credited.

## What Counts as a Vulnerability Here

Given this SDK's actual attack surface (an offline file/proof verifier, not
a server), the highest-severity class of bug is **a verifier that accepts
something it should reject** — for example, a signature check computed over
the wrong bytes, a scheme dispatch that picks the wrong algorithm, or an
offline proof that verifies against a differently-serialized (but
semantically equivalent) payload.

## What the Verifier Actually Does

Each claim below names the code that implements it.

- **Both offline file types derive their AES-256 key with HKDF-SHA256 (RFC 5869).** A license
  file uses `salt = "tamga:license-file-key-v1"`, `ikm = <license key>`, `info = "license-file"`
  (`Sources/Tamga/Crypto/Hkdf.swift::deriveLicenseFileKey`). A machine file uses
  `salt = "tamga:machine-file-key-v1"`, `ikm = <license key>`, `info = <machine fingerprint>`
  (`Sources/Tamga/Crypto/Hkdf.swift::deriveMachineFileKey`). The two derivations use different
  salts and are never interchangeable, so an **encrypted** machine file cannot be opened anywhere
  but on the machine it was issued for. That binding is cryptographic only for encrypted files: a
  *plain* machine file is signed but not encrypted, so the `fingerprint` argument is unused on that
  path and the file's binding lives in the `fingerprint` field of the signed payload. A caller who
  accepts plain machine files must compare `machine.fingerprint` against its own — the SDK returns
  the value but does not enforce the match, matching `tamga-go`'s `MachineFile.Verify`.
- **`exp` is enforced, with a 60-second clock-skew tolerance — for both file types.**
  `Sources/Tamga/Checkout/LicenseFile.swift::verifyWithClaims(publicKey:licenseKey:now:)` and
  `Sources/Tamga/Checkout/MachineFile.swift::verifyWithClaims(scheme:publicKey:licenseKey:fingerprint:now:)`,
  which share the single tolerance constant `LicenseFile.clockSkewToleranceSeconds` so the two
  paths cannot drift into different grace periods. The tolerance is deliberately
  small: the local clock belongs to the attacker, so a generous allowance is a free extension on
  every expired file. `verifyWithClaims` takes `now` from the caller so an app that keeps a
  server-supplied timestamp can pass that instead of trusting the system clock. A **missing** `exp`
  is legitimate on both file types — it means the checkout carried no `ttl` — and is not an error.
- **The signature covers the *string* bytes of `enc`, not the decoded payload**
  (`Sources/Tamga/Checkout/LicenseFile.swift::verify(publicKey:)`,
  `Sources/Tamga/Checkout/MachineFile.swift::verifyWithClaims(...)`). Getting that byte
  source wrong is the most consequential trap in the wire format. For an encrypted machine file
  `enc` is not base64 at all but `"<nonce_b64>.<cipher_b64>"`, and the signature still covers that
  whole string: verify first, then split, then decode each half, then decrypt. Nothing inside `enc`
  is parsed before the signature has passed.
- **Every signature is ML-DSA-87 under a context string fixed by the API that was called**
  (`Sources/Tamga/Crypto/MlDsa87.swift`): `tamga/license-file/v1` in `LicenseFile`,
  `tamga/machine-file/v1` in `MachineFile`, `tamga/offline-proof/v3` in `MachineProof.verifyV3`,
  `tamga/validation-response/v1` in the reply verifier. The context is handed to `MLDSA87`, which
  frames it as FIPS 204 requires (`0x00 ‖ len ‖ ctx ‖ M`); it is never prepended to the message.
  It is **never taken from the file**: `parse` requires the file's own `BEGIN` label, and the
  verifier then uses its own kind's context, so a genuine machine file relabelled `LICENSE FILE`
  fails the licence-file verifier (and the reverse) — the label is outside the signed bytes. The
  shared `wrong_context` vectors (right key, right bytes, wrong or empty context) are all refused
  in `MlDsaConformanceTests`, `ProofV3Tests` and `ResponseSigningTests`.
- **Keys and signatures are length- and prefix-checked before use**: a public key is exactly the
  2614-byte SPKI beginning `30820a32300b060960864801650304031303820a2100`, a signature exactly 4627
  bytes. A key set's `kid` is the first 8 bytes of SHA-384 over the SPKI DER; a key with another
  `algorithm` is never tried, even if its bytes are an ML-DSA key. `listSigningKeys()` recomputes
  each `kid` and drops an entry whose served `id` differs
  (`Sources/Tamga/TamgaClient+SigningKeys.swift`).
- **A failed signature reveals nothing unverified.** With a key set, every usable key is tried and
  the `kid` a file or proof claims is never read; when none verifies, the error is
  `TamgaSigningKeyError.signatureVerificationFailed(available:)` naming the set's own kids, and the
  payload is never decoded or decrypted to label the failure
  (`Sources/Tamga/Checkout/SigningKeySelection.swift`, `Sources/Tamga/ProofV3.swift`). Files and
  proofs accept retired keys, since they outlive a rotation; a live validation reply does not.
- **Signed JSON is strict** (`Sources/Tamga/StrictJSON.swift`): certificates, payloads, proof
  payloads and signed reply bodies are refused on a duplicated member name (after escape decoding),
  `NaN`/`Infinity`, a number outside the double range, or trailing data, so the SDK and any other
  parser cannot read two different values from one signed document. Foundation's
  `JSONSerialization` is not used for this: on Linux it keeps the last duplicate silently. A number
  that does not fit its field is `.offlineFileFormat`, never a trap.
- **Clocks and ages fail closed**: a `now` outside 0 … 253402300799 or a negative proof `maxAge`
  is `TamgaCheckoutError.invalidArgument`, and only `ProofMaxAge.unlimited` turns the proof age
  check off (`Sources/Tamga/Checkout/VerifyOptions.swift::OfflineChecks.validateClock`).
- **Machine files refuse a licence scheme other than `ML_DSA_87_SIGN`/unset** before any signature
  check (`Sources/Tamga/Checkout/MachineFile.swift::validatedAlgorithm`).
- **Decryption fails closed.** AES-GCM tag mismatch throws rather than returning plaintext
  (`Sources/Tamga/Crypto/AesGcm.swift::open`), and a truncated or overlapping PEM envelope throws
  the documented format error rather than trapping
  (`Sources/Tamga/Checkout/PemEnvelope.swift::strip`).
- **Offline proofs are v3**: `v3.<b64url payload>.<b64url signature>`, the signature over the ASCII
  bytes of the payload segment and verified before the payload is decoded; then `v == 3`, the
  account/machine/fingerprint/licence/product bindings, `suspended`, an `iat` more than 60 seconds
  ahead, the caller's `maxAge`, and the dataset (`Sources/Tamga/ProofV3.swift::verifyV3`).
- **Signed validation replies are a strict body envelope**
  (`Sources/Tamga/SignedEnvelope.swift`, `Sources/Tamga/ResponseSigning.swift`): exactly
  `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}`, with an unknown
  or duplicated member (also after escape decoding) or a non-string leaf refused rather than
  ignored, and never a fallback to the unsigned body. The checks run in the contract's order: form
  (chosen by whether this SDK sent a body, full-match patterns with ASCII `[0-9]`), nonce,
  `sha-512` content digest of the decoded inner body, signature base rebuilt from this SDK's own
  request, a 4627-byte signature verified only with the live key (status exactly `"active"` and no
  `retired` date; missing or unknown status is not live) whose computed `kid` is the reply's
  `keyid`, a strict-JSON inner body, and
  `|created − ts| ≤ 60 s` against the signed `ts`. The client decodes the verified inner body.

## Known, Deliberate Non-Vulnerabilities

The following are intentional design decisions, not bugs, and reports about
them will be closed without action (though corrections/clarifications are
welcome):

- The certificate's `alg` field is read but not itself covered by the
  signature (only `enc` is signed), and the FIPS 204 context does not cover
  it either. It never selects the signature verifier — that is always
  ML-DSA-87 under the context of the API that was called. `alg` chooses only
  AES-GCM-decrypt vs. plain-decode, and must be one of the two exact strings
  (`OfflineFileAlgorithm.parse`). Because every byte of `alg` is
  attacker-chosen on a file that otherwise verifies, it is matched exactly
  rather than substring-matched, and flipping it fails closed: a rejected
  `alg` never reaches a decoder at all, and a swapped *encoding* prefix is
  refused by the reader it names (a plain payload has no `.` for the
  dot-separated reader; a dot-separated one is not valid base64 for the plain
  reader, since `Data(base64Encoded:)` is strict and no call site passes
  `.ignoreUnknownCharacters`).
- `TamgaCheckoutError.decryptionFailed` is deliberately distinct from
  `.signatureVerificationFailed`, so a caller can say "check your license key" instead of "this
  file may be tampered with". Unlike a network-facing oracle there is no adversary benefit to
  collapsing the two for a file the user already holds.
- A plain (unencrypted) machine file is signed but not bound to one machine by the SDK. Its
  `fingerprint` argument is unused on that path, and the binding lives in the signed payload's own
  `fingerprint` field, which the caller compares. Only an *encrypted* machine file is bound
  cryptographically, through the fingerprint being HKDF `info`. This is deliberate and shared with
  the rest of the fleet (`tamga-go`'s `MachineFile.Verify` uses the fingerprint only for the
  encrypted branch too); see "What the Verifier Actually Does" above.

> **Corrected 2026-08-21.** This section previously claimed machine files "carry no `meta` claims
> and are not subject to the `+v2` `alg` check", and listed that under deliberate non-vulnerabilities.
> Both halves were false: `check_out_machine.rs` signs the same `LicenseFileClaims` struct the
> license path does, and `machine_file_alg_str` appends a mandatory `+v2`. The verifier did not read
> either, so a machine file with a one-hour TTL verified forever and a v1 downgrade was accepted —
> and this document told anyone who reported it that the behaviour was intended. Both are now
> enforced (`OfflineFileAlgorithm`, `MachineFile.verifyWithClaims`). If you reported either issue
> against an earlier version and were waved off on the strength of this section, you were right and
> the document was wrong.
