# Tamga

Official Swift SDK for Tamga. Integrate license activation, offline verification, and machine
management into your Swift applications.

Two independent surfaces, either usable without the other:

- **`TamgaClient`** talks to the API — validation, activation, checkout, heartbeats, components,
  processes and entitlements. Twenty `async` endpoints, seven auth transports, and automatic
  handling of HTTP 429.
- **`LicenseFile`, `MachineFile` and `MachineProof`** verify `.lic`/`.machine` files and offline
  proofs with **no network access at all**, once your account's public key is embedded in the app.
- **`OfflineActivator`** runs the whole air-gapped activation flow on a device that never reaches
  the API: request, signed bundle, renewal, deactivation. See [Offline activation](#offline-activation-air-gapped-devices).

Runs on macOS 26+, iOS 26+ and Linux, with an 80% line-coverage gate in CI. Every signature it
verifies is ML-DSA-87 (FIPS 204), a post-quantum scheme; see [Signatures](#signatures-ml-dsa-87).

**Integrating for real?** Read [Secure integration checklist](#secure-integration-checklist) first.
One Tamga account signs every product it owns with one key set, so a file or a server reply for
product A verifies in product B unless your app says which product it is.

## Install

Swift Package Manager, by git URL — SPM resolves packages by URL, and Tamga publishes no
central-registry package name:

<!-- x-release-please-start-version -->
```swift
// Package.swift
dependencies: [
    .package(url: "https://github.com/tamga-sh/tamga-swift", from: "1.10.0"),
]
```
<!-- x-release-please-end -->

Then add the `Tamga` product to your target:

```swift
.target(
    name: "YourApp",
    dependencies: [
        .product(name: "Tamga", package: "tamga-swift"),
    ]
)
```

Requires a Swift 6.2 toolchain (Xcode 26 or newer) and macOS 26+ or iOS 26+, or Linux.

**Why 26.** ML-DSA-87 is in CryptoKit only from the 26 releases (`MLDSA87`), and swift-crypto
re-exports CryptoKit on Apple platforms, so there is no ML-DSA implementation an earlier Apple OS
can reach. On Linux swift-crypto supplies the same `MLDSA87` API from its bundled BoringSSL. The
SDK refuses to fall back to any other algorithm, so an app that must run on macOS 15 or iOS 18 has
to stay on 1.7.x, which verifies signatures the current server no longer produces.

## Quickstart

Verify a license file that was checked out for a given license key. `parse` reads the PEM
envelope, `verifyAndDecrypt` checks the ML-DSA-87 signature, decrypts the payload, and enforces the
file's signed expiry **and** the licence's own state (a suspended or expired licence throws).
Say which product you are, and refuse plain files:

```swift
import Foundation
import Tamga

func activate(licenseFile pem: String, licenseKey: String, publicKey: Data, productId: String) {
    do {
        let license = try LicenseFile.parse(pem).verifyAndDecrypt(
            publicKey: publicKey,
            licenseKey: licenseKey,
            options: LicenseVerifyOptions(
                expectedProductId: productId, requireEncrypted: true, requireExpiry: true)
        )
        print("Verified license \(license.id)")
    } catch TamgaCheckoutError.licenseSuspended(let license, _) {
        print("License \(license.id) is suspended")
    } catch TamgaCheckoutError.licenseExpired(let license, _) {
        print("License \(license.id) has expired")   // `license` still carries the signed limits
    } catch TamgaCheckoutError.expired(let exp) {
        print("License file expired at \(Date(timeIntervalSince1970: TimeInterval(exp)))")
    } catch TamgaCheckoutError.signatureVerificationFailed {
        print("Signature check failed — this file is forged or corrupted")
    } catch {
        print("License file could not be verified: \(error)")
    }
}
```

`publicKey` is your account's ML-DSA-87 public key, shipped inside your app: the account's
`mlDsa87PublicKey` (or a key-set entry's `publicKey`), base64-decoded, which is the 2614-byte
`SubjectPublicKeyInfo` DER. Every
failure is a case of [`TamgaCheckoutError`](Sources/Tamga/Errors.swift); nothing here silently
returns an unverified `License`. For a licence file **and** its machine file, prefer
`TamgaOffline.verifyLicenseAndMachine` (see the checklist below).

## Environments (EE)

Pass `environment:` (an environment id or code) to `TamgaClient` and every request carries the
`Tamga-Environment` header; the anonymous health probe is the one exception. An environment-scoped
read or write needs it, because without it a write lands outside every environment. Environments are
an Enterprise feature: a Community server answers `402 EE_REQUIRED`, an unknown value
`400 ENVIRONMENT_INVALID`, and a credential that may not reach it `403 ENVIRONMENT_FORBIDDEN`.
The code the server resolved is in `APIError.responseMetadata.tamgaEnvironment`.

## Licensing in containers

A container, a Kubernetes pod, an auto-scaled instance or a cloned VM template has no hardware id
that means anything. Give the installation its own identity instead: a random id, generated once,
kept in storage you choose, and hashed into the fingerprint.

```swift
// A volume that outlives the container. Any OfflineStateBackend works (a keychain, a database).
let store = try InstallationIdentity.fileBackend(directory: "/var/lib/myapp")
let identity = try InstallationIdentity(state: store)

let options = CreateMachineOptions(installationIdentity: identity, licenseId: licenseId)
let activation = try await client.activateMachine(options)

let scheduler = HeartbeatScheduler(
    client: client, machineId: activation.machine.id, identity: identity,
    onTick: { _, error in if let error { log(error) } },
    onSequence: { sequence in if !sequence.isOK { log(sequence.status) } })
await scheduler.start()
```

The identity is only as durable as the store. Without a persistent volume every restart is a new
machine and takes a new seat until the old one is deleted or culled.

### Heartbeat sequence

Each heartbeat made with an identity presents the value the server issued for the previous one,
stored before the call returns. A copy of the store, or a restored snapshot, ends up presenting a
value another process has already used up. The client only reports the server's answer
(`onSequence`, `HeartbeatPing.sequence`). A scheduler built without `identity` sends exactly the
heartbeat it always sent.

### What counts as a clone

A restart is not a signal, and neither is the per-process boot nonce changing back and forth on its
own. The server detects a sequence **conflict**: a `.duplicate` or `.regressed` value presented by
a process other than the one that advanced the sequence. The first conflict makes
`Machine.cloneStatus` `.suspected`, which clears by itself after the policy's grace period;
sustained conflicts make it `.confirmed`. What happens then is the policy's choice:
`ValidationCode.cloneDetected` is answered only by a validation scoped to the machine's
fingerprint, under a policy with `clone_response: RESTRICT`. A license key cannot delete a
confirmed machine: the server answers `409 CLONE_STATUS_LOCKED`, so releasing that seat takes a
vendor credential. The dead-heartbeat cull does not remove a confirmed machine either.

### Replicas and stateless workloads

- **Replicas** should each have their own identity and storage (and so their own seat). Copies of
  one record are exactly what gets detected.
- **Sharing one identity** between processes works only through storage they really share, with a
  cross-process lock that works there, held over the whole load, ping and save. The SDK does not
  do that for you: it locks the store around the load and around the save, not across the
  request. Take a lock of your own (not the backend's lock file) around each
  `pingHeartbeat(machineId:identity:)` call, and do not use the scheduler for a shared identity.
- **Stateless workloads** have nowhere to keep an identity: do not activate a machine per
  instance. Validate the licence, or let one stateful service hold the activation and have the
  stateless replicas take a short lease from it.

## Releases and artifacts

`listReleases(options:)` (offset pages, filtered by product, channel and status) and
`getRelease(_:)` read releases; `checkForUpgrade` asks whether a newer one is on offer. With no
`constraint` the server offers **patch releases only** (`~x.y.z` of `version`); a constraint such
as `">=1.0.0"` widens that. `version` is plain semver (a `v` prefix is `422 INVALID_VERSION`), and
`204` (`.noneAvailable`) means nothing newer is on offer.

An artifact is the payload of a release, the file an updater downloads. A release holds artifacts
for several platforms, so choose by platform, arch and status:

```swift
let result = try await client.checkForUpgrade(UpgradeCheckOptions(
    productId: productId, platform: "darwin", filetype: "dmg",
    version: "1.2.0", constraint: ">=1.0.0"))
guard case .upgrade(let release) = result else { return }

// Follow page.nextCursor if a release can have more than 100 artifacts.
let page = try await client.listReleaseArtifacts(releaseId: release.id)
guard let artifact = page.items.first(where: {
    $0.status == "UPLOADED" && $0.platform == "darwin" && $0.arch == "arm64"
}) else { return }

try await client.downloadArtifact(artifact.id, to: URL(fileURLWithPath: "/tmp/update.dmg"))
// The file exists only if its bytes matched the published checksum and size.
```

For a container image, `filetype: "oci"` offers releases that bind one; pull it from the registry
by tag or digest:

```swift
let image = try await client.checkForUpgrade(UpgradeCheckOptions(
    productId: productId, platform: "linux/amd64", filetype: "oci",
    version: "1.2.0", constraint: ">=1.0.0", packageKey: "api"))
```

To fetch the bytes yourself, `downloadArtifact(_:ttl:)` returns the presigned URL:

```swift
let download = try await client.downloadArtifact(artifact.id)
// download.url: fetch it with no credentials and no redirect following.
```

**The URL is fetched by you, without credentials, and that is the whole design.** The route's
default answer is a `303 See Other` pointing at object storage. This SDK refuses redirects outright,
so `downloadArtifact` asks for `?redirect=false` and gets the presigned URL back in the body
instead — no 3xx is generated at all, which holds regardless of which HTTP client you inject.
The URL authenticates itself through its query string and needs no header of yours. A real
installer routinely exceeds the client's 32 MiB response cap, so these bytes never pass through the
API transport. If you fetch the URL yourself, `Artifact.checksum` is yours to verify.

### Verified downloads

Prefer letting the SDK fetch and check the file, with `downloadArtifact(_:to:)` as above.
`downloadArtifact(_:into:)` streams into a closure instead. It has already received data when a
mismatch is found, so trust nothing it wrote until the call returns. A mismatch is
`TamgaArtifactError.integrityMismatch`, and partial files are removed. An artifact with no SHA-256,
SHA-384 or SHA-512 checksum is refused with `.notVerifiable` before anything is downloaded; the size
is checked only when one is published. The default `URLSessionArtifactFetcher` sends no credential,
follows no redirect and gives up after 45 seconds without data, not after a total duration. It
cannot verify an object stored with `Content-Encoding: gzip`, which `URLSession` decompresses.
`maxBytes:` caps the size (no cap by default, so an artifact that publishes no size is unbounded).
Pass
your own `ArtifactFetching` for a proxy or a pinned session. The checksum comes from the same API
reply as the URL, so it protects against corruption and a tampered object store, not against a
compromised API.

`ttl` is the URL's lifetime in seconds, between `TamgaClient.minimumDownloadTTLSeconds` (60) and
`TamgaClient.maximumDownloadTTLSeconds` (604800, one week). Omit it for the server's 300-second
default. **For a licence-key or anonymous caller a download URL is valid for at most 300 seconds**
whatever `ttl` says, so fetch it straight away; vendor and product tokens may ask for up to a week.
Out-of-range values are refused before the request is sent.

**A `403` here is usually not a permissions problem.** The download enforces the owning release's
read gate as well as the permission, so a product's `CLOSED` distribution strategy, a suspended
license, an expired license under a policy whose `expirationStrategy` withholds newer builds, and a
missing release entitlement each answer `403` to a caller that *does* hold `artifact.download`.

`Artifact.redirectURL` is `nil` on list and show — the server omits the key there. Use
`downloadArtifact`, which returns the URL parsed and non-optional.

**The URL's scheme is validated for you.** `redirectUrl` is the one value in this SDK that is a URL
nobody here chose, and `URL(string:)` is not a guard: it accepts `file:///etc/passwd` (reporting
`isFileURL == true`), `javascript:`, `data:`, `ftp:`, the bare path `/etc/passwd`, and
`C:\Windows\x` with the scheme `"C"`. Since the documented next step is to hand the result to
`URLSession.download(from:)`, a `file:` URL surviving that far is a local-file read at a path the
response body chose. `downloadArtifact` therefore requires `http` or `https` (case-insensitively —
`URL` does not normalise the scheme) plus a host, and throws `TamgaError.malformedResponse`
otherwise. The raw `Artifact.redirectURL` string is **not** checked; validate it yourself if you
use it instead of `ArtifactDownload.url`.

## Machine fingerprints

Two ways to get a fingerprint, and the SDK never mixes them:

- **Hardware** (`HardwareFingerprintDetector`): the SDK reads one hardware source, hashes it with
  your account UUID, and tells you which source it used and how strong it is.
- **Custom** (`TamgaFingerprint.compute`, above): you choose the components. Use this for
  CI runners and per-user licensing, where the machine is not the unit you license. For containers,
  Kubernetes and auto-scaling groups see [Licensing in containers](#licensing-in-containers).

```swift
// Off the main actor: detect() reads files or calls IOKit and blocks until they return.
let fingerprint = try await Task.detached {
    try HardwareFingerprintDetector(namespace: accountUUID).detect()
}.value

// Writes metadata.fingerprint = {scheme, source, strength}; other metadata keys pass through.
let options = CreateMachineOptions(hardwareFingerprint: fingerprint, licenseId: licenseId)
let activation = try await client.activateMachine(options)

// Keep fingerprint.source.label in your config and pin it from then on.
let pinned = HardwareFingerprintDetector(namespace: accountUUID).sources([fingerprint.source])
```

`client.detectFingerprint()` does the same with the client's account id as the namespace; that id
must be the account **UUID**. A slug is refused with `HardwareFingerprintError.invalidNamespace`,
because one app using the slug and another the UUID would turn one machine into two seats. Pass
`HardwareFingerprintOptions(namespace:)` if your client is configured with a slug.

### Sources

| Label | Strength | Where |
|---|---|---|
| `platform-uuid` | `hardware` | macOS `IOPlatformUUID` |
| `smbios-serial` | `hardware` | macOS `IOPlatformSerialNumber`; Linux, pinned only |
| `smbios-system-uuid` | `hardware` | Linux, pinned only (root-only file) |
| `boot-disk-serial` | `hardware` | Linux |
| `permanent-mac` | `hardware-weak` | Linux |
| `os-machine-id` | `os-install` | Linux `/etc/machine-id`, iOS `identifierForVendor` |

Default order: macOS `platform-uuid` then `smbios-serial`; Linux `boot-disk-serial`, then
`permanent-mac`, then `os-machine-id` (only if allowed). Everything is a local read: no network, no
subprocess, no root, nothing written to disk, and only the namespaced SHA-256 leaves the machine.

The platform facts below come from the plan's research of 2026-12-02 (an Ubuntu 6.8 VMware guest,
read as an unprivileged user and inside a throwaway container, plus Apple's documentation). They are
observations on those machines, not guarantees, and the reads are fast but not benchmarked: check
your own targets.

- **macOS** reads need no privilege. Per that research, a
  Virtualization.framework VM keeps its id when its bundle is copied.
- **Linux** reads use no privilege: the boot disk's serial from udev data or `/sys/class/nvme`, else a
  burned-in non-USB NIC address. In the research, a VMware disk had no serial unless
  `disk.EnableUUID=TRUE` was set, and a container had no udev, so there you get a weak MAC or
  `HardwareFingerprintError.noUsableSource`. That is reported, never papered over with a weaker source.
- **Root Linux services** can pin `smbios-system-uuid` (`.sources([.smbiosSystemUUID])`). The
  default never depends on privilege, so a root run and a user run agree.
- **iOS** exposes no hardware id. The only source is `identifierForVendor` (`os-machine-id`), so the
  default result is `noUsableSource`: opt in with `.allowOsInstallIds()` or use a custom id. Off the
  main thread, `detect()` blocks its thread while it reads that id on the main queue, so it
  deadlocks if the main thread is waiting for the thread that called it (a semaphore or
  `DispatchQueue.main.sync` around it). Never wait for `detect()` from the main thread.

`metadata.fingerprint` is reserved for the SDK. Creating a machine (`createMachine`, and so
`activateMachine`) whose own `metadata` already holds a top-level `fingerprint` key, with any value
including `null`, throws `HardwareFingerprintMetadataError.reservedKey` before any request is sent.
**This is a behaviour change in 1.6.0 for the plain string path too:**
`CreateMachineOptions(fingerprint:licenseId:)` now records `{"scheme": "custom"}` under that key, so a
caller who already stored their own `fingerprint` metadata key must move it to another name. Keys such
as `Fingerprint`, `fingerprints` or a nested `fingerprint` are not reserved.

`fingerprint.metadata(merging:)` returns the activation metadata (your keys plus the reserved
`fingerprint` entry) if you send it by another route, and throws the same error.

A bad pin is refused before anything is read, as `HardwareFingerprintError.invalidOptions`: an empty
list, a duplicate source, or `os-machine-id` without `allowOsInstallIds()`. A pinned source that
simply does not exist here (say `platform-uuid` on Linux) is tried and reported as
`not-on-this-platform`. Where there is nothing to try at all (iOS without the opt-in, or a platform
with no source), `noUsableSource` has an empty attempts list and `error.reason` is
`.notOnThisPlatform`.

### OS-install ids are refused by default

`/etc/machine-id` and `identifierForVendor` are copied along with a disk image, so a clone gets the
same fingerprint and shares one seat. `allowOsInstallIds()` accepts them and the result then reports
`strength == .osInstall`. Pinning `.osMachineID` without it is an `invalidOptions` error, so a saved
label of `os-machine-id` needs the opt-in again. The server flags a fingerprint below the policy minimum; it does not refuse
it.

### Adopting detection on an installed base

Nothing here changes a fingerprint that is already registered, and the only way to break an existing
activation is to start sending a **different value** for a machine that is already activated: the
server then sees a new machine, takes a second seat, and a full licence answers
`MACHINE_LIMIT_EXCEEDED`.

1. **Existing installs keep their stored fingerprint.** Do not replace it with `detect()` output on
   upgrade. Persist the fingerprint you activated with, and reuse it.
2. **Use `detect()` for new activations only.**
3. **To migrate an installed base** (for example to close the cloning hole for machines already in
   the field), activate the new fingerprint first and delete the old machine after it succeeds, so
   the licence never drops to zero seats. That briefly needs one free seat: raise the overage
   allowance or release a seat beforehand.
4. **The SDK never rewrites or "upgrades" a fingerprint silently, and `detect()` never reads a stored
   one.** The fingerprint is always your explicit input.

### Pinning, offline use and privacy

1. On first activation, store `fingerprint.source.label` in your config.
2. Detect with `.sources([savedSource])` from then on. That stops a later source switch (a disk that
   gains a serial) without weakening clone resistance, because the value is always re-read.

A cached `.machine` file lets a clone run offline until its `exp`. Give cached files a bounded
`ttl` (7 to 30 days is typical).

The value never contains a raw serial, UUID or MAC, and neither `description` nor any error does
either. The example in `Examples/hwfp` prints `<fingerprint hex> <source label>`.

### Reading how the server rated a fingerprint

The server records the descriptor above on the machine and rates it **itself**, from the source
label alone, so a patched client cannot talk its way up. Read the rating back:

```swift
let machine = try await client.getMachine(machineId)
// "tamga-hw-v1" / "custom" / nil, then the source label, then the server's own rating.
print(machine.fingerprintScheme ?? "none", machine.fingerprintSource ?? "none",
      machine.fingerprintStrength.wireValue)
if machine.fingerprintBelowMinimum {
    // The policy asked for a stronger fingerprint than this machine has. Warn-only:
    // the machine is still activated and validates.
}

// The weak machines of one licence, whatever their policy says.
var options = ListMachinesOptions(licenseIds: [licenseId])
options.fingerprintStrengths = [.hardwareWeak, .osInstall, .custom, .unreported]
let weak = try await client.listMachines(options: options)
```

`ServerFingerprintStrength` is `.hardware`, `.hardwareWeak`, `.osInstall`, `.custom` or `.unreported`,
plus `.unknown(String)` for a level a newer server adds, so such a level never makes a machine
undecodable. It is a different type from `FingerprintStrength`, which is the label this SDK *claims*
in `metadata.fingerprint` and which the server ignores. A policy's weakest accepted level is
`Policy.fingerprintMinStrength` (`nil` = no minimum). Machines created before the server tracked
this, and every response from an older server, read as `.unreported` with no scheme and no source.
A signed `.machine` file carries the same four attributes when the server that issued it knew them.

## Fingerprint canonicalisation

The server stores `fingerprint TEXT NOT NULL` with no length limit, no `CHECK` and no
normalisation, unique per `(license_id, fingerprint)`. So `"ABC-123"`, `"abc-123"` and
`" ABC-123 "` are three machines occupying three seats on one license. `TamgaFingerprint` collapses
the differences that are accidents of formatting, and only those:

```swift
let fingerprint = try TamgaFingerprint.compute([
    .init(label: "machine-id", value: machineId),
    .init(label: "disk", value: diskSerial)
])
do {
    let activation = try await client.activateMachine(
        CreateMachineOptions(fingerprint: fingerprint, licenseId: licenseId))
    print("activated \(activation.machine.id), verdict \(activation.meta.code.wireValue)")
} catch let TamgaError.activationRejected(code, _) {
    // Any verdict but VALID (suspended, expired, wrong product, ...): the machine this call
    // created was deleted again. (HEARTBEAT_NOT_STARTED is not a rejection: the machine is kept.)
    print("not activated: \(code.wireValue)")
} catch let TamgaError.activationRollbackFailed(code, _, rollbackError) {
    print("not activated: \(code.wireValue); deleting the machine failed too: \(rollbackError)")
}
```

The rule, identical in all eight SDKs:

```text
canonical   = "tamga-fingerprint-v1" <US> join(<US>, sort_bytewise(["label=value"]))
fingerprint = lowercase_hex(SHA-256(UTF-8(canonical)))     // 64 characters
```

`<US>` is U+001F. Component order does not matter (they are sorted). Surrounding ASCII whitespace
is trimmed from values. Labels must be non-empty ASCII printable `0x21`–`0x7E` without `=`; values
may contain `=`, non-ASCII text, or nothing at all.

Three things it deliberately does **not** do, each of which throws or is documented rather than
being quietly applied:

- **No Unicode normalisation.** Foundation offers `precomposedStringWithCanonicalMapping` and using
  it here would be one line. It is left out because NFC needs a new dependency in Rust and Go and
  ICU or hand-rolled tables in C11 — and a rule eight ports cannot implement identically is worse
  than no rule, because it would give one machine two fingerprints depending on which SDK the app
  was written in. **If your values can arrive in more than one normal form, normalise them
  yourself before calling.**
- **No case folding.** Lowercasing a base64 or hex identifier corrupts it.
- **No repair.** An empty label, a duplicate label, a non-ASCII label, a control character in a
  value, or an empty component list all throw
  [`TamgaFingerprintError`](Sources/Tamga/Fingerprint.swift). Stripping a control character instead
  would map two different inputs onto one seat.

`TamgaFingerprint.canonical(_:)` returns the pre-hash string, which is worth logging when two
machines disagree — a 64-character hash says nothing about which component differed.

## Offline verification

### License files (`.lic`)

`verifyWithClaims` is the full form: it returns the signed claims alongside the license and takes
the current time from you, so an app that keeps a server-supplied timestamp can verify against
that rather than a clock the user controls.

```swift
import Foundation
import Tamga

func claims(for pem: String, licenseKey: String, publicKey: Data, serverNow: Int64) throws {
    let (license, claims) = try LicenseFile.parse(pem).verifyWithClaims(
        publicKey: publicKey,
        licenseKey: licenseKey,
        now: serverNow
    )

    print("license \(license.id), issued at \(claims.iat), checkout id \(claims.jti)")
    if let exp = claims.exp {
        print("expires at \(exp)")
    } else {
        print("no ttl was requested at checkout — this file does not expire")
    }
}
```

**Only ML-DSA-87 files verify.** A `.lic` file's `alg` must be exactly `base64+ml-dsa-87` or
`aes-256-gcm+ml-dsa-87`, and its payload must carry the signed `meta` claims (`iat`, `exp`,
`jti`, `kid`). A file from an older server (`…+ed25519+v2`, `…+ecdsa-p384+v2`, …) is rejected
outright, with no fallback path: check it out again. See
[SECURITY.md](SECURITY.md#ml-dsa-87-signatures-compatibility-warning) for the upgrade.

### Machine files (`.machine`)

Machine files are ML-DSA-87-signed like licence files. You pass the licence's `scheme` in, and
the file's self-declared `alg` never picks the verifier. Decryption needs both the license key and
the fingerprint of the machine the file was issued for:

```swift
import Foundation
import Tamga

func verifyMachineFile(
    _ pem: String,
    scheme: LicenseScheme,
    publicKey: Data,
    licenseKey: String,
    fingerprint: String
) throws -> Machine {
    try MachineFile.parse(pem).verifyAndDecrypt(
        scheme: scheme,
        publicKey: publicKey,
        licenseKey: licenseKey,
        fingerprint: fingerprint
    )
}
```

`scheme` is `LicenseScheme(wireValue: license.scheme)`: `.mlDsa87Sign` (`ML_DSA_87_SIGN`) or
`.none` (unset, which the server treats as `ML_DSA_87_SIGN`). Any other value, including a scheme
an older server issued (`ED25519_SIGN`, `ECDSA_P384_SIGN`, `RSA_2048_*`), is `.unknown` and
throws `TamgaCheckoutError.schemeNotSupported`.

The public key is the 2614-byte SPKI DER, as for licence files. `alg` must be exactly
`base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`, the signed payload carries `meta` claims, and `exp`
is enforced with the same 60-second tolerance. A file whose checkout carried no `ttl` has no `exp`
and genuinely never expires.

> **A plain machine file is bound to its machine by comparison.** An encrypted file is bound
> because `fingerprint` is the HKDF `info`: issued for another machine, it fails to decrypt. A
> plain file is signed but not encrypted, so the SDK compares the signed `fingerprint` with yours
> and throws `TamgaCheckoutError.fingerprintMismatch` on a difference — without that, one plain
> `.machine` file would work on every machine. Pass `MachineVerifyOptions(requireEncrypted: true)`
> to refuse plain files altogether (the server hands plain files only to vendor tokens).

To supply a trusted timestamp instead of the local clock, or to read `iat`/`jti`/`kid` back, use
`verifyWithClaims(scheme:publicKey:licenseKey:fingerprint:now:)`:

```swift
let (machine, claims) = try MachineFile.parse(pem).verifyWithClaims(
    scheme: scheme,
    publicKey: publicKey,
    licenseKey: licenseKey,
    fingerprint: fingerprint,
    now: trustedUnixSeconds
)
```

> **A machine file must carry `license_id` and `policy_id`.** Every verify entry point (stand-alone,
> with claims, with a key set, and `TamgaOffline.verifyLicenseAndMachine`) throws
> `TamgaCheckoutError.offlineFileFormat` for a file that lacks either, never a pass. The server has
> signed both since 2026-09-06; a `.machine` file issued before then does not carry them and is now
> refused, so check out again any older file you cached.

### Key rotation

A file signed before the account rotated its signing key does not verify against the current key.
Pass a **key set** instead of a single key and it does. Every usable key in the set is tried; the
`kid` a file or proof names is outside what you can trust before the signature passes, so it is
never consulted, and a file no key verifies is never decoded or decrypted to explain the failure:

```swift
import Foundation
import Tamga

func verify(pem: String, licenseKey: String, keys: [TamgaSigningKey], serverNow: Int64) throws {
    do {
        let result = try LicenseFile.parse(pem).verifyWithClaims(
            signingKeys: keys,
            licenseKey: licenseKey,
            now: serverNow
        )
        if result.key.isRetired {
            // Authentic, but issued before the last rotation. Time for a fresh checkout.
        }
    } catch TamgaSigningKeyError.signatureVerificationFailed(let tried) {
        // No key in the set verifies it (`tried` lists the set's own kids). The file is
        // forged, corrupted, or signed by a key your build does not carry. Do not fetch
        // keys to "fix" it: ship a build that carries the new key. The key set is a trust
        // anchor and must only grow in a release.
        print("not signed by any of \(tried)")
    } catch TamgaSigningKeyError.noUsableSigningKey {
        // The set holds no ML-DSA-87 key at all.
    }
}
```

A `kid` is the first **eight bytes** of `SHA-384` over the public key's **SPKI DER** — the
decoded bytes, all 2614 of them, not the base64 text and not the bare 2592-byte key — hex-encoded
in lower case, so sixteen characters. `TamgaSigningKey.keyId(forPublicKey:)` computes it (and
returns `nil` for anything that is not an ML-DSA-87 SPKI), and
`TamgaSigningKey.mlDsa87(publicKey:)` builds a whole key record from a public key alone.

**The key set must be compiled into your build.** An application installed on a customer's
machine or site verifies only against keys shipped inside it, and must never merge keys fetched at
runtime into that set. A fetched set is only as trustworthy as the channel it arrived over: merging
lets a rogue host, a TLS-intercepting proxy or an edited config inject the attacker's own key and
sign any licence. Handle rotation by shipping the new public key in a release *before* the account
rotates, and keep retired keys in the set.

`TamgaClient.listSigningKeys()` exists for **vendor backends** (your own server, with an admin
token, that you control) and tooling. It needs the `account.read` permission, which a license-key
credential does not hold, so an embedded client gets `403` anyway. The set always holds the
account's current key (`algorithm: "ml_dsa_87"`). The client recomputes each `kid` from the served
public key and drops an entry whose served `id` differs, or that is not an ML-DSA-87 SPKI (such as
a retired key of an earlier algorithm), so what comes back is only keys that can verify.

Files and proofs verify under retired keys too, since they outlive a rotation. A signed validation
reply does not: it is live, so it is only checked against the key it names, and only if that key
is live (`isLive`: `status` exactly `"active"` and no `retired` date). A fetched key with no status
is not live. A pinned key built with `mlDsa87(publicKey:)` is live unless you give it another
status.

### Offline proofs

`generateOfflineProof` returns `proof` (`meta.proof`): `v3.<payload>.<signature>`, both segments
base64url without padding. The signature is ML-DSA-87 (context `tamga/offline-proof/v3`) over the
ASCII bytes of the payload segment, and the payload binds the account, the machine, the licence and
product, the moment it was issued, and a dataset you choose — put a fresh nonce of your own in it.
Verify it with `MachineProof.verifyV3`; `maxAge` has no default, so "unlimited" is a decision you
write down:

```swift
let verified = try MachineProof.verifyV3(
    proof,
    signingKeys: embeddedKeys,            // compiled into your build
    expected: ProofV3Expectation(
        accountId: accountId, machineId: machineId, fingerprint: fingerprint,
        productId: myProductId, dataset: .object(["nonce": .string(nonce)])),
    maxAge: .seconds(300),
    now: trustedNow
)
```

The signature is checked before anything is decoded; then `v == 3`, the bindings,
`license.suspended` (`.licenseSuspended`), an `iat` more than 60 seconds ahead
(`.proofNotYetValid`), and the age (`.proofTooOld`). Generating a proof is gated on the caller's
role, so a licence-key credential gets `403`: proofs are produced by your backend and verified
wherever you need them. The `v1x0.` and `v2.` proofs of earlier servers are refused.

## Offline activation (air-gapped devices)

For a machine that never reaches the Tamga API. The customer carries a request from the device to
the offline activation page (on any machine with a browser), and a signed `.tamga` bundle back.
`OfflineActivator` does no networking: it builds the request, imports the bundle, and re-verifies it
at every start. The state lives in a sealed record in a directory you choose.

```swift
// The account's signing keys, compiled into the build. Never fill this from a fetched key set.
let trustedKeys: [TamgaSigningKey] = [.mlDsa87(publicKey: embeddedPublicKeyBase64)]

let activator = try OfflineActivator(config: OfflineConfig(
    accountId: accountId, productId: productId, licenseKey: licenseKey,
    fingerprint: OfflineFingerprint(hardwareFingerprint),
    trustedKeys: trustedKeys,
    state: OfflineFileStateBackend(directory: stateDirectory),
    pageBaseURL: "https://console.example.com"))

// At every start look before you create: a request that is already waiting is shown again.
do {
    switch try activator.status().state {
    case .none, .tombstoned:
        // Show the URL as a QR code, or save request.fileBytes as request.fileName.
        show(try activator.createRequest(.activate).url)
    case .pending:
        show(try activator.pendingRequest().url)
    case .installed:
        // A few milliseconds (one ML-DSA-87 verification and two file verifications, hardware
        // dependent), uncached: call it at start-up and before a gated feature, not in a hot loop.
        unlock(try activator.verifyInstalled().bundle.expiresAt)
    }
} catch TamgaOfflineError.stateTampered {
    // The stored record does not open (damaged, or a different licence key or device). Starting a
    // new activation replaces it; the customer then gets a new bundle from the page.
    show(try activator.createRequest(.activate).url)
}

// Later, with the .tamga file the customer brought back:
let installed = try activator.importBundle(bundleText)
```

- **Renew** with `createRequest(.renew)` before the bundle's `expiresAt`; **deactivate** with
  `createDeactivationReceipt()`, which disables the licence locally first and then returns the
  receipt the customer carries to the page to free the seat. Receipts are a list
  (`pendingReceipts()`, `clearDeactivationReceipt(jti:)`), at most 16; one older than seven days is
  made again whenever it is shown, because the server refuses requests older than 30 days.
  Importing an activate or renew bundle for the same machine removes that machine's pending receipts
  (the device is in service again, so "this device has disabled itself" is no longer true); receipts
  of other machines stay.
- **A receipt the server will never accept is dead: clear it.** When the page or the API answers a
  receipt with `404` (the seat is already gone) or another non-retryable `4xx`, deliver it no more
  and call `clearDeactivationReceipt(jti:)` for it. Receipts you do not clear count toward the
  16-receipt cap, and at the cap the next `createDeactivationReceipt()` is `OFFLINE_RECEIPT_LIMIT`.
- A pending activation or renewal request waits 30 days. `createRequest` is idempotent while one
  waits (the same text comes back), `discardPending()` drops it. Call `status()` first instead of
  creating a new request on every launch.
- **Errors.** Offline rules throw `TamgaOfflineError` (`code` is the cross-SDK name, for example
  `OFFLINE_NONCE_MISMATCH`); the licence- and machine-file checks inside a bundle throw the usual
  `TamgaCheckoutError` (`.expired`, `.productMismatch`, `.fingerprintMismatch`, ...). Anything wrong
  with a bundle before its signature has been verified is the single opaque
  `OFFLINE_BUNDLE_INVALID`. `verifyInstalled()` throws `TamgaCheckoutError.expired`,
  `clockRollback` or `bundleRevoked` when the licence can no longer be used: in the first two the
  remedy is a renewal (`createRequest(.renew)`), in the last a new activation. `TamgaOfflineError` is
  exhaustive, like `TamgaCheckoutError`: a case added in a later release is a source-breaking
  change for a `switch` without `default`. `createRequest(_:)` takes the same kind enum as the other
  SDKs, and `.deactivate` there is refused with `invalidConfiguration` (use
  `createDeactivationReceipt()`).
- **Recovery.** What to do when a step fails:

  | Error | Meaning | Do this |
  |---|---|---|
  | `OFFLINE_REQUEST_EXPIRED` (page or server `422`) | the request is more than 30 days old | `discardPending()`, then `createRequest(...)` again |
  | `OFFLINE_REPLAY_EXPIRED` (page or server `422`), or `importBundle` throws `TamgaCheckoutError.expired` for a bundle that has already run out | the request was answered before, but the bundle issued for it has expired | `discardPending()`, then create a new request and bring a new bundle |
  | `TamgaCheckoutError.fileNotYetValid` (`FILE_NOT_YET_VALID`) on `importBundle` | the device clock is more than 60 s behind real time, so a freshly issued bundle is dated in its future | correct the device clock, then import the same bundle again (a replay of the request returns the same bundle) |
  | `OFFLINE_RECEIPT_LIMIT` | 16 receipts are waiting | deliver them, or `clearDeactivationReceipt(jti:)` the ones the server refused for good |
  | `OFFLINE_REQUEST_TOO_LARGE` | a built request is over 1536 bytes (local only) | shorten `machine.name`, `hostname` or `platform` |
  | `OFFLINE_CONFIG_INVALID` | a configuration or request field is not acceptable (local only) | fix the named field; the error never carries the value |

  `OFFLINE_REQUEST_TOO_LARGE` and `OFFLINE_CONFIG_INVALID` are raised on the device and never sent
  by the server; no local failure uses the server's own `OFFLINE_REQUEST_INVALID`.
  `FINGERPRINT_MISMATCH` is likewise the server's `422` for a deactivation whose fingerprint differs
  from the machine's, with the same meaning as on a bundle import.
- **Online deactivation can be refused too.** `TamgaClient.deleteMachine(_:)` with a licence key is a
  seat transfer: once the policy's `max_transfers_per_year` is reached it throws `422`
  `TRANSFER_LIMIT_EXCEEDED` (`TamgaAPIErrorCode.transferLimitExceeded`, on `TamgaError.apiCode`), the
  machine keeps its seat, and the vendor must raise the limit or free the seat. The offline
  deactivation receipt hits the same limit at the page.
- **Time.** Verification uses `max(system clock, highest time this device has seen)`. A system clock
  set back by more than `rollbackTolerance` (60 to 3600 seconds, default 300) is `CLOCK_ROLLBACK`;
  importing a fresh renewal is the way out of a clock that was once set far forward.
- **A record that does not open** is `STATE_TAMPERED` (the example above catches it): a damaged
  file, another licence key, product, account or fingerprint, and a mis-set licence key are
  indistinguishable from each other, because the sealing authenticates them all the same way.
  `createRequest(.activate)` recovers by starting over from an empty record (the time mark, the
  revoked-bundle list and any outstanding receipt are gone). A symbolic link planted at the state
  path is replaced by that call; a directory, FIFO or device there is never deleted, and the call
  fails naming the path for you to remove.
- **Several processes** may share one state directory: every update holds an exclusive lock on
  `offline-state.lock` next to the record, so none loses another's deactivation.
- **Where the state lives.** `OfflineFileStateBackend(directory:)` writes a `0600` file named
  `offline-state-swift-v1.bin` in a `0700` directory (each SDK has its own name, so two SDKs sharing
  a directory for the same account and product do not read each other's record), atomically, refusing symbolic links and anything that is not a regular file.
  `OfflineStateDirectory.default(accountId:productId:)` gives the platform's usual place on macOS and
  Linux; **iOS has none, so pass a directory of your application's** (its Application Support
  directory). For a stronger store implement `OfflineStateBackend` (`load`, `store` and
  `withExclusiveAccess`, the last one required: it must keep two activators or processes from losing
  each other's updates, or, for a store one activator in one process owns, say so explicitly by
  calling `withoutExclusion(_:)`) on top of the keychain; the SDK ships no keychain
  backend. The state directory should be private (`0700`): ownership of the lock and state files is
  not checked, so another user able to write there could only make calls fail.
- **Tests.** `TamgaTesting` builds bundles in the server's format:
  `TestSigningKey.offlineBundle(TestOfflineBundleSpec(request: request.text))`.

### What the sealed state does not protect

The record is sealed with a key derived from the licence key and the fingerprint. That stops third
parties and casual edits. It does **not** stop the licence holder: they hold both inputs, so they can
derive the key and forge the record, replay an old bundle, undo a local deactivation or lower the
time mark, until the bundle's own expiry. The real bounds are the server-side `offline_ttl` and the
transfer limit: a vendor who needs a hard bound must set `offline_ttl`. A keychain- or
hardware-backed `OfflineStateBackend` raises the bar; it does not remove the gap.

## Secure integration checklist

Each point closes a way a genuine Tamga file or reply is made to unlock something it was never
issued for.

1. **Embedded public key set.** Keys compiled into your build, never fetched at runtime
   (`GET /signing-keys` needs `account.read`, which licence keys do not have).
2. **`TamgaOffline.verifyLicenseAndMachine`** with `expectedProductId`, `requireEncrypted` and
   `requireExpiry`, and a **trusted clock** in `now`. It also binds the machine file to the licence,
   the policy and the fingerprint. A file checked out without a `ttl` expires with the licence, and a
   perpetual licence's file never expires: pass a `ttl` at checkout and `requireExpiry` here for a
   bounded offline period.
3. **A product-pinned client:** `TamgaClient(productId:)` (or `scope.product`). Validation, activation
   and the client-side scope assertion then treat a licence of another product — or a reply that does
   not say which product it is — as `PRODUCT_SCOPE_MISMATCH`, even from a server that drops the scope.
   Use `validateById`, never `quickValidate`: its reply is flat, carries no `product_id`, and cannot
   be product-bound.
4. **`ResponseSigning` with `require: true`**, so a validation reply cannot be forged or replayed.
5. **Entitlements only from the signed `entitlements` / `metadata`**, never from `included`, which is
   unsigned. A file from a server that predates the field throws `.entitlementsUnavailable`.
6. **Offline proofs v3** with a verifier nonce in `dataset` and a `maxAge`.

```swift
import Foundation
import Tamga

// 1. Keys compiled into your build, never fetched at runtime. Keep retired keys
//    in the list and ship a new key in a release *before* the account rotates.
//    `publicKey` is the account's `mlDsa87PublicKey`: base64 of the 2614-byte SPKI.
let embeddedKeys = [
    TamgaSigningKey.mlDsa87(publicKey: "MIIKMjALBglghkgBZQMEAxMDggohAB6tz1Jz1EEh...")
]

// The product this app is. One account signs every product with one key set,
// so a file or reply for another product verifies unless you say which one you are.
let myProductId = "01936f3e-0000-7000-8000-00000000d001"

// 2. Offline: the licence file and its machine file, as a pair, with a trusted clock.
func verifyOffline(
    licenseFile: String, machineFile: String, licenseKey: String,
    fingerprint: String, trustedNow: Int64
) throws -> VerifiedLicenseAndMachine {
    try TamgaOffline.verifyLicenseAndMachine(
        licenseFile: licenseFile,
        machineFile: machineFile,
        credentials: OfflineCredentials(licenseKey: licenseKey, fingerprint: fingerprint),
        signingKeys: embeddedKeys,
        options: LicenseVerifyOptions(
            expectedProductId: myProductId,
            requireEncrypted: true,
            requireExpiry: true,
            requiredEntitlements: ["EXPORT"],   // 5. signed entitlements, never `included`
            now: trustedNow
        )
    )
}

// 3 and 4. Online: a product-pinned client that insists on signed replies.
func makeClient(accountId: String, licenseKey: String) -> TamgaClient {
    TamgaClient(
        accountId: accountId,
        auth: .licenseKey(licenseKey),
        productId: myProductId,
        responseSigning: ResponseSigning(keySet: embeddedKeys, require: true)
    )
}

func activate(_ client: TamgaClient, licenseId: String, fingerprint: String) async throws {
    do {
        let activation = try await client.activateMachine(
            CreateMachineOptions(fingerprint: fingerprint, licenseId: licenseId))
        print("activated machine \(activation.machine.id)")
    } catch let TamgaError.activationRejected(code, _) {
        // Any verdict but VALID (and HEARTBEAT_NOT_STARTED): the machine was deleted again.
        print("not activated: \(code.wireValue)")
    } catch let TamgaError.activationRollbackFailed(code, _, rollbackError) {
        // Rejected, and deleting the machine failed too: it still holds a seat.
        print("not activated: \(code.wireValue); delete it yourself: \(rollbackError)")
    }
}

// 6. Offline proof v3: put a fresh nonce of your own in the dataset, and bound the age.
func verifyProof(
    _ proof: String, expectedNonce: String, machine: ProofV3Expectation, trustedNow: Int64
) throws -> VerifiedProofV3 {
    var expected = machine
    expected.productId = myProductId
    expected.dataset = .object(["nonce": .string(expectedNonce)])
    return try MachineProof.verifyV3(
        proof, signingKeys: embeddedKeys, expected: expected,
        maxAge: .seconds(300), now: trustedNow)
}
```

**Trust anchor.** A key set fetched at runtime is only trustworthy in a backend you control.
An application on a customer's machine or site must verify only against keys compiled into its build and
must never merge fetched keys into that set. Rotate by shipping the new key in a release *before* the
account rotates, keeping retired keys in the set.

## Testing your integration

Since the ML-DSA-87 switch every Tamga signature carries a FIPS 204 context string, so a test can no
longer sign its own licence files with a general-purpose signature API. The **`TamgaTesting`**
library product generates a throwaway ML-DSA-87 key and builds signed artefacts in the server's
exact format, which this SDK's public verifiers accept. Add it to a **test** target only:

```swift
.testTarget(
    name: "YourAppTests",
    dependencies: [
        "YourApp",
        .product(name: "TamgaTesting", package: "tamga-swift"),
    ]
)
```

> **Test-only.** Never embed a test key's public half in a shipped build: anyone could then mint
> licences your app would accept. Never use it with real customer data. `Tamga` does not link
> `TamgaTesting`, so a production target that depends only on `Tamga` cannot contain it.

```swift
import Tamga
import TamgaTesting
import Testing

@Test("the app accepts a licence file its tests signed themselves")
func appAcceptsATestSignedLicenceFile() throws {
    // A throwaway key. Its public half goes into the code under test as the
    // trusted key set; it must never reach a shipped build.
    let signer = try TestSigningKey()
    let trustedKeys = [signer.signingKey]

    // A minimal valid licence, with one field overridden.
    let payload = TestLicensePayload(key: "TEST-KEY", entitlements: ["EXPORT"])
    let pem = try signer.licenseFile(payload, encrypted: true)

    let verified = try LicenseFile.parse(pem).verifyWithClaims(
        signingKeys: trustedKeys, licenseKey: "TEST-KEY", now: payload.claims.issuedAt)
    #expect(verified.license.entitlements == ["EXPORT"])
}
```

What `TestSigningKey` provides, all of it verified by the SDK's own public entry points:

- **The key:** `TestSigningKey()` (random) or `TestSigningKey(seed:)` (32 bytes, for a reproducible
  public key); `publicKeySPKI`, `publicKeyBase64`, `kid`, `signingKey`; `sign(_:context:)` with a
  `TestSigningContext`. `sign(_:rawContext:)` signs under any context, for negative tests only.
  There is no way to import another private key, and nothing prints key material.
- **Files:** `licenseFile(_:encrypted:)` and `machineFile(_:encryptedWithLicenseKey:)`, plain
  (`base64+ml-dsa-87`) or encrypted (`aes-256-gcm+ml-dsa-87`), taking a `TestLicensePayload` or
  `TestMachinePayload` whose every field is overridable (ids, `product_id`, `policy_id`,
  entitlements, suspended, expiry, `extraAttributes`, and the signed `claims`: `iat`, `exp`, `jti`,
  `kid`). The `rawPayload:` overloads sign JSON you supply, byte for byte.
- **Offline proofs:** `offlineProof(_:)` from a `TestProofPayload` (or `offlineProof(rawPayload:)`).
- **Signed validation replies:** `signedValidationResponse(body:for:)` answers the `URLRequest` your
  `HTTPRequestPerforming` test double received (it reads the nonce, method, path and body), with a
  `TestValidationPayload` as the body.
- **Key sets:** `TestSigningKey.keySet(current:retired:)`, to test that files issued before a
  rotation still verify.

Signing is randomised, so two signatures over the same input differ: assert that something
verifies, never that it equals a stored signature.

## Signatures (ML-DSA-87)

Licence files, machine files, offline proofs and signed validation replies are all
**ML-DSA-87** (FIPS 204, pure, hedged; `Sources/Tamga/Crypto/MlDsa87.swift`). Ed25519, ECDSA and RSA
are not implemented and there is no fallback. Each kind is signed under its own FIPS 204 context
string, which the ML-DSA library frames itself (`0x00 ‖ len ‖ ctx ‖ message`); this SDK never
prepends it to the message:

| kind | context |
|---|---|
| licence file | `tamga/license-file/v1` |
| machine file | `tamga/machine-file/v1` |
| offline proof | `tamga/offline-proof/v3` |
| validation reply | `tamga/validation-response/v1` |

**The API you call picks the context, never the file.** `LicenseFile` always verifies with the
licence-file context and `MachineFile` with the machine-file one, and each requires its own `BEGIN`
label at `parse`. The label is outside the signed bytes, so a genuine machine file relabelled as a
licence file fails the licence-file verifier, and the reverse. The context does not cover the
unsigned `alg`, which is pinned to `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`.

A public key is the account's `mlDsa87PublicKey`: standard base64 of a 2614-byte SPKI DER whose
first 22 bytes are `30820a32300b060960864801650304031303820a2100`; anything else is refused before
it reaches the library (`MlDsa87.rawPublicKey(fromSPKI:)`). A signature is exactly 4627 bytes. A
key's `kid` is the first 8 bytes of SHA-384 over the SPKI DER, in lower-case hex. On Apple platforms
the primitive is CryptoKit's `MLDSA87`, which is why the minimum is macOS 26 / iOS 26; on Linux it
is swift-crypto's BoringSSL-backed `MLDSA87`, with the same context-taking API. Coming from 1.7?
See [Upgrading from 1.7](#upgrading-from-17).

## Security notes

Every claim here names the code that implements it.

- **Both file types derive their AES-256 key with HKDF-SHA256 (RFC 5869).** License files use
  `salt = "tamga:license-file-key-v1"`, `ikm = <license key>`, `info = "license-file"`
  (`Sources/Tamga/Crypto/Hkdf.swift::deriveLicenseFileKey`); machine files use
  `salt = "tamga:machine-file-key-v1"`, `ikm = <license key>`, `info = <fingerprint>`
  (`Sources/Tamga/Crypto/Hkdf.swift::deriveMachineFileKey`). The two are never interchangeable.
- **`exp` is enforced with a 60-second clock-skew tolerance**
  (`Sources/Tamga/Checkout/LicenseFile.swift::verifyWithClaims`). The tolerance is small on
  purpose: the local clock belongs to the attacker.
- **The license-file signature covers the base64 *string* bytes of `enc`, not the decoded
  payload** (`Sources/Tamga/Checkout/LicenseFile.swift::verify`).
- **`alg` is matched exactly, never substring-matched**
  (`Sources/Tamga/Checkout/OfflineFileAlgorithm.swift`): it sits outside the signature, so on an
  otherwise valid file every byte of it is attacker-chosen. It only selects plain versus encrypted;
  the signature scheme is fixed by the SDK, and a machine file's `scheme` argument must be
  `.mlDsa87Sign` or `.none` (`Sources/Tamga/Checkout/MachineFile.swift::validatedAlgorithm`).
- **Both file types' `exp` claims share one tolerance constant**
  (`Sources/Tamga/Checkout/LicenseFile.swift::clockSkewToleranceSeconds`), so they cannot drift
  into different grace periods.
- **The machine-file verifier is tested against files the server itself issued**
  (`Tests/TamgaTests/Fixtures/MachineFiles/`, driven by `manifest.json`) — not against
  certificates this repo encoded, which is how a shared misreading of the wire format stayed
  invisible to CI across the whole SDK fleet.
- **Everything fails closed**: AEAD tag mismatch throws instead of returning plaintext
  (`Sources/Tamga/Crypto/AesGcm.swift::open`), and a malformed PEM envelope throws the documented
  format error instead of trapping (`Sources/Tamga/Checkout/PemEnvelope.swift::strip`).
- **Offline proofs are v3**: ML-DSA-87 over the ASCII bytes of the payload segment, verified before
  the payload is decoded (`Sources/Tamga/ProofV3.swift::verifyV3`).
- **Nothing unverified is read to label a failure.** When no key in the set verifies a file or
  proof, the error is `TamgaSigningKeyError.signatureVerificationFailed(available:)` with the set's
  own kids; the payload is not decoded or decrypted to find out which key it names
  (`Sources/Tamga/Checkout/SigningKeySelection.swift::resolve`).
- **Signed JSON is parsed strictly** (`Sources/Tamga/StrictJSON.swift`): certificates, payloads,
  proof payloads and signed reply bodies with a duplicated member name, `NaN`/`Infinity`, or a
  number outside the double range are refused with this SDK's own error, so two parsers can never
  read two different values out of one signed document. A number that fits a double but not the
  field (an `iat` beyond `Int64`) is the same `.offlineFileFormat`, never a trap.
- **Clocks and ages fail closed.** A `now` outside 0 … 253402300799 (year 9999) or a negative proof
  `maxAge` is `TamgaCheckoutError.invalidArgument`; only `ProofMaxAge.unlimited` turns the proof age
  check off (`Sources/Tamga/Checkout/VerifyOptions.swift::OfflineChecks.validateClock`).
- **Plain files are bound by comparison.** A plain `.lic` is compared with the supplied licence key
  and a plain `.machine` with the fingerprint, in constant time
  (`Sources/Tamga/Checkout/VerifyOptions.swift::ConstantTime`); the licence's `suspended` and
  `expiry` are enforced by default (`LicenseVerifyOptions.enforceLicenseState`), and an `iat` more
  than 60 seconds ahead of the clock is refused as a clock-rollback signal.
- **Validation replies can be signed** (`Sources/Tamga/ResponseSigning.swift`). The request carries
  `Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="…"`, and a signed `2xx` body is exactly
  `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}`
  (`Sources/Tamga/SignedEnvelope.swift`): parsed strictly, so an extra or duplicated member (also
  after escape decoding) or a non-string leaf is `RESPONSE_SIGNATURE_INVALID`, never a fallback to
  the unsigned body. There are no signature headers: a 4627-byte signature overflows a reverse
  proxy's header buffer, so it travels in the body, and a content-coded reply verifies after the
  transport decodes it. The client decodes the verified inner `body`. The signature is ML-DSA-87
  (context `tamga/validation-response/v1`), checked only with the live key (status exactly
  `"active"`, no `retired` date) whose computed `kid` equals the reply's `keyid`, over the status, the `sha-512` digest of the inner body, the request method and
  path, **the digest of the exact request body bytes this SDK sent**, and the signature parameters. The body binding stops a relay
  stripping `scope.fingerprint` or `scope.entitlements` from your request and forwarding the signed
  `VALID` of the unscoped call. A request with a body must get the 5-component reply and a request
  without one (`quickValidate`) the 4-component reply; the other form, including a downgrade, is
  `RESPONSE_SIGNATURE_INVALID`. The request digest is recomputed locally, never read from the reply,
  and the nonce is echoed back. The verified inner body must be strict JSON. `created` must be within 60 seconds of the signed `ts` (`meta.ts`, or
  the top-level `ts` of the flat quick-validate reply); the local clock is not used. Verified
  against all 11 cases of the shared vectors in `Tests/TamgaTests/Fixtures/Vectors/`, plus the
  wrong-context case. The `require` setting decides only what an unsigned `2xx` reply does; an
  error reply is never signed and is the usual typed error.
- **Offline check order** (`LicenseFile.verifiedPayload`): signature, encryption requirement,
  decrypt, shape, key compare, **product and policy**, `exp`/`iat`, licence state, entitlements.
  Product and policy come first so that an expired or suspended file of another product reports
  `.productMismatch` and never reaches a grace-period handler that would keep reading its limits.
  Entitlement codes match byte for byte: `"Pro"` is not `"pro"` (the online `scope.entitlements`
  match is case-insensitive; do not rely on that offline).
- **Secrets do not print.** `License`, `ValidationResult`, `TamgaClient` and every `AuthTransport`
  render the credential redacted in `print`, `debugPrint` and `dump`, and a transport error drops the
  failing URL, so a `.queryParameter` credential is not in it
  (`Sources/Tamga/Transport+Helpers.swift::withoutRequestURL`).

Full policy, including how to report a vulnerability: [SECURITY.md](SECURITY.md).

## Known gaps

This SDK is a protocol client, not a licensing-enforcement framework. The following are
deliberate boundaries, not oversights.

**Left to your application**

- **Machine fingerprints in containers and fleets.** Hardware detection is opt-in and has no answer
  for a container, a Kubernetes pod or an auto-scaled instance (a cloned VM template shares its
  hardware ids, a container has none): use `InstallationIdentity` or a deployment id there.
  See [Licensing in containers](#licensing-in-containers),
  [Machine fingerprints](#machine-fingerprints) and
  [Fingerprint canonicalisation](#fingerprint-canonicalisation).
- **Embedding the account public key.** Rotation and key-id handling are no longer yours: pass a
  `[TamgaSigningKey]` compiled into your build to the offline verifiers and they select the key the
  file names. See [Key rotation](#key-rotation) and the [trust anchor](#secure-integration-checklist) rule.
- **Persistence.** The online client writes nothing to disk on its own. The offline activator and
  `InstallationIdentity` write only to the store you give them. Storing `.lic`/`.machine` files,
  deciding when to refresh them, and securing the license key in the keychain are yours. The only
  cache is the 60-second in-memory entitlement cache, which does not survive a restart.
- **Grace periods and offline policy**, and **enforcement**: a `ValidationCode` says what happened,
  not what your app should do about it.
- **Deciding what to do with a machine whose activation could not be validated.** If
  `activateMachine` creates the machine and then the validation call fails, the machine is handed
  back on `TamgaError.activationValidationFailed` rather than deleted — a network blip is not a
  verdict about the license. Retry the validation, or delete it with `deleteMachine(_:)`.
- **Clock trust.** A user who moves the clock backwards can revive an expired file. Offline
  verification accepts an explicit `now`, so you can pass a server-supplied timestamp.

**Server-side behaviour this SDK inherits**

- **License-key auth is off by default.** `AuthTransport.licenseKey` authenticates only when the
  license's policy sets `authentication_strategy` to `LICENSE` or `MIXED`. The column defaults to
  `TOKEN`, and `NONE` behaves the same way at that gate, so against a default policy every call
  fails `401 LICENSE_NOT_ALLOWED`. That is a policy configuration precondition — retrying it, or
  asking the user for a different key, accomplishes nothing.
- **Session-cookie auth needs an `Origin`, and the failure mode hides that.** The server does not
  reject a cookie whose `Origin` does not match its configured console origin — it *ignores* the
  cookie and treats the request as anonymous, so the `401` you get back says no credentials were
  provided. `TamgaClient` now sends the header for `AuthTransport.sessionCookie` and for no other
  transport, defaulting to `TamgaClient.defaultPortalOrigin`; pass `origin:` if your server sets a
  different one, and match it exactly. One consequence rides along: any request carrying an
  `Origin` makes `quickValidate` skip its `last_validated_at` write, so under cookie auth that
  write does not happen.
- **5 of the 23 `ValidationCode` values are unreachable.** All 23 are modelled;
  `ValidationCode.isReachable` reports which. Do not build behaviour on an unreachable one.
  `heartbeatNotStarted`, `heartbeatDead` (fingerprint scope under `requireHeartbeat`) and
  `tooManyUsers` are reachable since the API patch.
- **Six of the eight `Scope` fields are enforced** — product, policy, user, environment,
  fingerprint and entitlements. `version` and `checksum` are not sent at all: present on the
  request they make the server reject the whole validate call with `422 SCOPE_NOT_SUPPORTED`.
- **`scope.entitlements` takes entitlement codes**, compared case-insensitively, satisfied by
  policy-inherited entitlements as well as directly attached ones.
- **Machine `memory` and `disk` are megabytes, not bytes.** Reporting bytes inflates the license's
  running total by 1,048,576× and trips `MEMORY_LIMIT_EXCEEDED` on the next activation.
- **Policy limits are checked twice**, at machine creation and again at validation, and the
  policy's overage strategy decides which one refuses. `activateMachine` handles both: a
  create-time `422` throws `machineOverLimit` with nothing to roll back, and an overage-path
  rejection deletes the row it created. Every other verdict than `VALID` (suspended, expired, a
  product-scope mismatch, ...) deletes it too and throws `TamgaError.activationRejected` (or
  `.activationRollbackFailed`, carrying both failures, if the delete failed). `HEARTBEAT_NOT_STARTED`
  is the one exception: a machine created a moment ago cannot have pinged, so it is kept.
- **The heartbeat window is `policy.heartbeat_duration`, and 600s is only the fallback** the
  server applies when the policy leaves that field null. `HeartbeatScheduler.window` and the
  `defaultInterval` derived from it are both computed against the 600s fallback, so on a policy
  with a shorter window that default ping rate is too slow and machines will report `.dead`. Use
  `HeartbeatScheduler.sizedToPolicy(client:machineId:licenseId:)`, which reads the window off the
  licence's policy and sizes the interval from it — one extra request at startup. It reads the
  policy once and does not track later changes to it.
- **Every ping interval is floored at one second**, on both schedulers and however you reach them.
  `0.5` becomes `1`, and so do `0`, a negative and `.nan`; nothing throws, and an interval a real
  caller would pass is untouched. That is a bound on the request rate, not a rounding convenience:
  `Task.sleep` honours a sub-second delay *exactly* (measured on Swift 6.3: `0.001` sleeps a mean
  1.5 ms, about 665 pings a second), so a guard on only the non-positive case bounds nothing. To
  ask for the default, omit the parameter — passing `0` now means one second, not 200.

  The floor costs nothing a policy can express. `heartbeat_duration` is an integer-**seconds**
  column, and the server judges liveness on *truncated* whole seconds — `heartbeat_status_within`
  compares `(now - last_heartbeat_at).num_seconds() <= window_secs`, and `num_seconds()` truncates
  — so a machine first reads `.dead` at an age of `window_secs + 1`. Every window carries one free
  second, and a 1s window pinged every 1s has two seconds of slack, not zero. What does degrade is
  the divisor's promise of two tolerable consecutive losses: window 3 is where floor and divisor
  first agree, 2 keeps one spare ping, 1 keeps none. The window no interval can hold is `0`, not
  `1` — its whole grace *is* that free second. `interval(forWindowSeconds:)` therefore substitutes
  the 600s fallback *window* for a non-positive one before dividing, rather than dividing the raw
  value and letting the floor catch it: the verdict is `.dead` either way, so the schedule that
  reaches it with 200× fewer requests wins. A ~333 ms ping would in fact hold a `0` window, and is
  deliberately not used — it would tie this SDK's request rate to a server implementation artifact.
  A negative window is unserveable at any rate. The whole interaction is pinned as a table in
  `HeartbeatFloorTests`.
- **`Machine.nextHeartbeatAt` cannot be used to discover the window.** What it is computed against
  depends on which call produced the machine: `createMachine`, `activateMachine`, `pingHeartbeat`,
  `resetHeartbeat` and `updateMachine` return the written row without the policy joined, so it is
  `lastHeartbeatAt + 600s` whatever the policy says, while `getMachine`, `listMachines`,
  `checkOutMachine` and `generateOfflineProof` derive it from the policy. Two responses for the
  same machine seconds apart can disagree, and nothing on the wire says which you are holding.
- **`.dead` never comes back from a ping** — but it is ordinary elsewhere. `pingHeartbeat` writes
  `last_heartbeat_at = NOW()` and then derives the status from that same timestamp, so it answers
  `.alive` or `.resurrected`; `createMachine` and `resetHeartbeat` answer `.notStarted`; and
  `validate` emits `heartbeatDead` only under `scope.fingerprint` with the policy's
  `requireHeartbeat` set — never from a ping response. A `.dead` branch in a tick callback is
  still unreachable code.
  `getMachine`, `listMachines`, `checkOutMachine`, `generateOfflineProof` — and `updateMachine`,
  a write that never touches the heartbeat column — can all report it. The rule that survives new
  routes is *what the response was built from*: a status derived from a timestamp the same request
  just wrote can never be `.dead`.
- **`.dead` would not mean the machine is gone either.** It means only that the last ping is older
  than the window. Culling is gated on the policy's `requireHeartbeat`, which is off by default, so
  on a default policy the row and its seat stay put however long a machine reads `.dead`, and the
  next ping revives it. So the rule is positive: the loop stops on no status at all —
  `HeartbeatScheduler` does not, deliberately. The one terminal signal a ping can give is a `404`
  (`TamgaError.isNotFound`), and that is what should trigger re-activation.
- **`resetHeartbeat` and `generateOfflineProof` always return `403` to a license-key credential.**
  Both are role-gated server-side; neither is available to an embedded client.
- **`quickValidate` writes `last_validated_at`** on every call — except when the request carries an
  `Origin` header, in which case it silently does not, with an identical response either way. For a
  genuinely side-effect-free check use `validateById` with `ValidateOptions(skipTouch: true)`.
- **`listEntitlements` is not paginable.** `page[after]` is ignored on that route, so `nextCursor`
  is always `nil` and a license with more than 100 effective entitlements cannot be enumerated in
  full. `hasEntitlement` reads that single page, so a `false` is authoritative only below the
  ceiling. Component listing is unaffected — keyset pagination works there.
- **An entitlement can be a named, per-license meter, not just a boolean flag.** `Entitlement.kind`
  (`.flag`/`.meter`) is always present; the license-scoped listing also carries `maxValue` (the
  effective cap, `nil` for unlimited) and `currentValue` (the running count, `0` if never
  incremented or if this entitlement is only policy-inherited and never directly attached — check
  `inherited` to tell the two apart). `incrementEntitlementUsage`/`decrementEntitlementUsage`/
  `resetEntitlementUsage` mirror `pingHeartbeat`/`resetHeartbeat`'s shape one level deeper in the
  URL, and only work on a *directly attached* entitlement — one only inherited via the license's
  policy 404s until you attach it directly:

  ```swift
  let entitlement = try await client.incrementEntitlementUsage(
      licenseId: license.id, entitlementId: "REQUESTS-ENTITLEMENT-ID")
  print("\(entitlement.currentValue ?? 0) / \(entitlement.maxValue.map(String.init) ?? "unlimited")")

  // catch let error as TamgaError where error.isMeterLimitExceeded:
  //     print("meter \(error.meterLimitEntitlementId ?? "?") is at its cap")
  ```
- **The auto-update check's "no update" answer does not mean "you are up to date".**
  `checkForUpgrade` returns `.noneAvailable` for two server-side situations the server refuses to
  distinguish: there is no newer release, *or* there is one and this licence is not entitled to it.
  Both answer `204`, deliberately, so a denial cannot leak "a newer version exists but you cannot
  have it". Render it as "no update available" and hang renewal prompts off the licence's own
  expiry instead. A *suspended* licence is told, though — that one is a `403`.
- **`getPolicy` is unreachable with a licence key; `getLicensePolicy` is the same resource through
  a permission a licence token actually holds.** `GET /policies/{id}` asks for `policy.read`,
  which is not in the licence-token permission set, so it `403`s. `GET /licenses/{id}/policy` asks
  for `license.read`, which is. Both are exposed and each one's docs point at the other.
- **`getLicense`, `getLicensePolicy`, `updateMachine` and `deleteMachine` are not scoped to your
  own licence.** No machine or licence read/write route applies a licence-scope check, and a
  licence token's default permissions include `license.read`, `machine.read`, `machine.update` and
  `machine.delete`. So a licence key can read any licence in the account — **including its
  cleartext `key`** — and update or delete any machine in it. That is server-side and this SDK
  cannot fix it; it is documented here rather than papered over. Reported upstream.
- **`listMachines` has no fingerprint filter.** Its only near-equivalent is `query`
  (`filter[q]`), a `%term%` substring match spanning `name`, `hostname` and `fingerprint` — so
  compare `Machine.fingerprint` yourself on the results. `reactivateMachine` does exactly that.
- **`reactivateMachine` resolves a `409 FINGERPRINT_TAKEN` only within your own licence.** All
  three machine-uniqueness strategies include the caller's own rows, so a genuine re-activation is
  always found. A conflict raised by the wider scopes — the same fingerprint on a *different*
  licence — is rethrown unchanged rather than resolved, because that is the seat-sharing those
  scopes exist to refuse, and a machine resource carries no `license_id` for you to notice it with.
- **`health()` is the one call that goes out anonymously, deliberately.** The server resolves a
  request's credential *before* checking whether the route is public, so an unusable credential
  rejects `/v1/health` too — and in the server's default singleplayer mode a licence key under a
  default policy is unusable (`401 LICENSE_NOT_ALLOWED`). A probe that fails whenever your
  credential is the thing under suspicion answers nothing, so this one sends none. Every other
  route carries the credential you configured.
- **Nothing on the server ever deletes a process row.** The reaper meant to cull processes past
  their 30-second window does not run, so a registration this SDK creates and never deletes is
  permanent — and processes count against `policy.max_processes`. Call `deleteProcess`, or
  `ProcessHeartbeatScheduler.stopAndDelete()`, on the way out.
- **No RFC 9421 response-signature verification here.**
- **Artifact writes are absent.** `artifact.create`/`update`/`delete` are not in a licence token's
  permission set — publishing a build is an operator action. Reading and downloading artifacts
  *are* wrapped; see [Release artifacts](#release-artifacts).

**Transport hardening**

- **Redirects are refused.** The API never legitimately redirects on a route this SDK calls, and a
  3xx can carry credentials to a host you never configured.

  Measured on `URLSession` against a loopback server with the refusal disabled: the follow-up
  request is rebuilt *without* the original `Authorization` header, cross-origin **and**
  same-origin, so `.licenseKey`, `.bearer` and the `basic*` forms are already protected by the
  framework and `.queryParameter` is displaced by the target's own query string. **`.sessionCookie`
  is the exception** — it is a manually-set `Cookie` header with `httpShouldSetCookies` disabled,
  nothing strips it, and it reached a different-origin target intact. That one form is what this
  refusal actually protects.

  Across this SDK fleet the leaking credential differs by runtime — `URLSession` and .NET's
  `HttpClient` strip `Authorization` on every hop, while the Fetch standard strips it cross-origin
  only, and a directly-set `Cookie` forwards on all three. There is no general rule to lean on, so
  refusing outright is the only policy that does not depend on which header a platform happens to
  protect.

  The one route that *does* redirect by default is the artifact download, and `downloadArtifact`
  asks it not to, so no 3xx is generated at all — a property of the request rather than of
  whichever HTTP client you inject. See [Release artifacts](#release-artifacts).
- **Response bodies are capped at 32 MiB, enforced during the transfer.** A response that declares
  more than the cap is refused before any body arrives, and one that declares nothing is cut off the
  moment the running total crosses it. A timeout bounds how long a response may take, not how large
  it may be.
- **Requests carry a resource timeout, not just a per-request one.** `timeoutIntervalForRequest`
  resets on every chunk received, so a server trickling bytes can hold a connection open
  indefinitely under it alone.
- **Cancelling the calling task cancels the request**, rather than abandoning the `await` while the
  transfer continues in the background.

**Packaging**

- **A machine's `group` and `owner` sub-resources are not wrapped.**
  `GET`/`PATCH /machines/{id}/{group,owner}` return `groups` and `users` resources — two domains
  this SDK models nowhere else, and reassigning a machine's owner or group is an admin-console
  concern rather than an embedded-client one. Deliberate, and matching `tamga-python`'s call.
- **`TamgaObjC` exports no public interface yet.** The target builds and can be linked on Apple
  platforms, but the Objective-C wrapper over the Swift API is not written. It is excluded from
  Linux builds, where Objective-C interop does not exist.
- **Files, proofs and replies signed before the ML-DSA-87 switch no longer verify.** See
  [Upgrading from 1.7](#upgrading-from-17).

## Upgrading from 1.7

The server now signs everything with ML-DSA-87 (it replaced an unreleased ECDSA P-384 draft and
the Ed25519 and RSA schemes before it, because every elliptic curve falls to a quantum computer).
This release follows it with no compatibility mode:

- **Minimum platform is macOS 26 / iOS 26** (Linux unchanged); tvOS, watchOS and visionOS are no
  longer declared. ML-DSA is not available to an earlier Apple OS; see [Install](#install).
- **Embed the new key.** Replace the Ed25519 key in your build with the account's
  `mlDsa87PublicKey` (base64 SPKI DER), via `TamgaSigningKey.mlDsa87(publicKey:)`.
  `TamgaSigningKey.ed25519(publicKey:)` and `ed25519Algorithm` are gone; `keyId(forPublicKey:)`
  and `computedKeyId` are now SHA-384 over the SPKI DER and optional.
- **Check out again** every cached `.lic` and `.machine` file: the `…+ed25519+v2` / `…+ecdsa-…` /
  `…+rsa-…` `alg` values are refused.
- **Offline proofs:** `MachineProof.verifyV2`, `ProofV2Expectation`, `VerifiedProofV2`,
  `OfflineProofResult.proofV2` and the `v1x0` `MachineProof` parser are replaced by
  `MachineProof.verifyV3`, `ProofV3Expectation` and `VerifiedProofV3`; `OfflineProofResult.proof`
  carries the `v3.` proof.
- **`LicenseScheme`** is `.none`, `.mlDsa87Sign` or `.unknown(String)`; the Ed25519, ECDSA and RSA
  cases are removed and such a licence throws `.schemeNotSupported`.
  `TamgaSigningKeyError.keyIdNotApplicable` is removed: every machine file names its signing key.
- **Signed replies** use the body envelope described in [Security notes](#security-notes); the
  request no longer forces `Accept-Encoding: identity`. They verify only under a live key
  (`TamgaSigningKey.isLive`: `status` exactly `"active"` and no `retired` date); any other key in
  the set is skipped for replies (files and proofs still accept it).
- **Key-set verification** throws `TamgaSigningKeyError.signatureVerificationFailed(available:)`
  (the set's kids) when no key verifies; `.unknownSigningKey(kid:available:)` is removed, because
  the `kid` a file names is no longer read before its signature passes.
  `TamgaClient.listSigningKeys()` drops entries whose served `id` is not the kid of their key.
- **Strict inputs:** certificates, payloads, proofs and signed reply bodies must be strict JSON (no
  duplicate member names, no `NaN`/`Infinity`, no number outside the double range), or verification
  throws `.offlineFileFormat`. A clock outside 0 … 253402300799 or a negative proof `maxAge` throws
  the new `TamgaCheckoutError.invalidArgument`; only `.unlimited` turns the proof age check off.
- **Empty credentials bind nothing, so they are refused.** A plain licence file verified with an
  empty licence key throws `.licenseKeyMismatch`, and a plain machine file with an empty
  fingerprint throws `.fingerprintMismatch`, on every entry point. Key status is an allowlist:
  a key is live only with `status == "active"` and no `retired` date, so a fetched key with a
  missing, unknown or differently cased status is not live (`isRetired` is `!isLive`).

## Live server tests

`swift test` runs against mocks. The `Live server` suite also activates a machine, sends two
heartbeats and deactivates it on a real Tamga server, and runs only when all three variables are
set. The licence's policy must allow licence-key authentication, a free machine seat is needed, and
the server must support heartbeat sequences.

```sh
TAMGA_TEST_URL=https://api.example.com TAMGA_TEST_ACCOUNT=<account-uuid> \
TAMGA_TEST_LICENSE_KEY=<key> swift test --filter LiveServerTests
```

## Documentation

- [tamga.sh](https://tamga.sh) — product documentation and the SDK protocol reference.
- [`SECURITY.md`](SECURITY.md) — the verification contract, ML-DSA-87, and vulnerability reporting.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — build, test and release workflow.
- [`CLAUDE.md`](CLAUDE.md) — architecture, dev commands, and gotchas for contributors.

## License

MIT — see [LICENSE](LICENSE).
