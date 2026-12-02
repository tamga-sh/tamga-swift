// swift-tools-version:6.2
import PackageDescription

// MARK: - tamga-swift

// Official Swift SDK for Tamga. Integrate license activation, offline
// verification, and machine management into your Swift applications.
//
// SwiftPM's PackageDescription has no keywords/tags field, so the SDK fleet's
// canonical keyword set (licensing, software-licensing, license-key,
// activation, entitlements) has nowhere to live in this manifest. On Swift
// Package Index those come from the repository's own GitHub topics, which are
// set on the repository rather than in tracked files.
//
// Architecture (see CLAUDE.md for the full rationale):
//   Tamga       -- public Swift API: the HTTP client (TamgaClient/Transport)
//                  plus offline verification (license files, machine files,
//                  offline proofs), which needs no network at all.
//                  All crypto/offline-verification primitives (Ed25519 verify,
//                  AES-256-GCM open, HKDF-SHA256 derive, ECDSA-P256 and RSA
//                  verify) are native Swift on apple/swift-crypto -- see
//                  Sources/Tamga/Crypto/. No FFI boundary, no binary target.
//   TamgaObjC   -- Objective-C interop target. Builds and links, but exports no
//                  public interface yet.
//   TamgaTests  -- Swift Testing (import Testing, NOT XCTest).
//
// Until 2026-08-12 this package instead bound to tamga-c (a Rust reference
// implementation exposed through a C ABI) for the same 4 operations, via a
// TamgaCore binaryTarget + CTamgaShim C target. Deliberately replaced with a
// native reimplementation -- see CLAUDE.md's "Crypto Architecture" section
// for why.

// Linux support.
//
// `platforms:` only constrains Apple platforms; it says nothing about Linux, so this package
// nominally built for Linux while being impossible to compile there -- every Crypto/ file imported
// CryptoKit and Rsa.swift imported Security, both Apple-only. Moving to apple/swift-crypto fixes
// that with ONE code path rather than a `#if canImport(Security)` split: divergent per-platform
// crypto is precisely what produced the curve-confusion bug class this SDK family's audit found in
// 3 of 5 reimplementations, and a second implementation is a second place for it to reappear.
//
// swift-crypto is pinned to the 5.x line, and the floor is not cosmetic.
//
// 5.2.0 is the floor (the release that carries every fix below), and the manifest therefore needs
// swift-tools-version 6.2, which is what swift-crypto 5.0 declares as its own minimum. That is a
// toolchain floor bump from 6.0: building this package now needs Xcode 26 / Swift 6.2 or newer.
//
// What the floor excludes:
//   * 3.x -- a memory-safety bug on the RSA public-key parse ERROR path:
//     `_RSA.Signing.PublicKey(derRepresentation:)` corrupts the heap when the DER fails to parse
//     (GHSA-8q93-f6xh-4f6f, "double-free when parsing RSA public key fails", fixed in 4.5.1).
//     Reproduced against 3.15.1 with a standalone probe -- 2000 sequential malformed parses abort
//     with `nanov2_guard_corruption_detected`, while valid parses never do. That path is reachable
//     from production with attacker-supplied bytes: `Rsa.importPublicKey` hands it whatever public
//     key a caller passes for machine-file and offline-proof verification, and a malformed key is
//     precisely what an attacker would supply. `RsaTests` feeds it a malformed key on purpose.
//   * 4.x below 4.5.2 -- `keySizeInBits` was derived from the modulus byte length, so a 2041-bit
//     modulus padded into 256 bytes reported 2048 and passed `Rsa.importPublicKey`'s guard (see
//     RsaTests.shortModulusDoesNotReportAs2048Bits).
//   * Every 4.x release, for two advisories fixed only on the 5.x line (5.1.2): GHSA-rch3-xxjq-365j
//     (X25519 accepts low-order public keys, critical) and GHSA-c24m-vphm-p22w (Scrypt ignores
//     maxMemory). This SDK uses neither X25519 nor Scrypt, so neither was reachable here, but a
//     dependency range that still admits a release with a published critical advisory is not
//     something to ship. GHSA-jwv7-rv4f-rff2 (VOPRF input length, fixed in 5.0.3) is likewise
//     unused here.
//
// 4.0.0 renamed `_CryptoExtras` to `CryptoExtras`, dropping the underscore, so the import below is
// a supported module name rather than an SPI-flavoured one.
//
// `Crypto` forwards to CryptoKit on Apple platforms, so this is not an extra dependency there so
// much as a portable spelling of the same primitives. `CryptoExtras` supplies RSA, which neither
// CryptoKit nor `Crypto` expose.
// TamgaObjC is Apple-only and is conditionally excluded below.
//
// A Package.swift manifest is Swift evaluated on the host, so `#if canImport(Darwin)` decides at
// manifest-evaluation time whether the Objective-C interop target exists at all. Without this the
// Linux build gets all the way through the Tamga module and then fails compiling TamgaObjC.m on
// `#import <Foundation/Foundation.h>` -- Objective-C interop simply does not exist on Linux, so
// there is nothing to conditionally compile *inside* the target either.
#if canImport(Darwin)
let objcProducts: [Product] = [.library(name: "TamgaObjC", targets: ["TamgaObjC"])]
let objcTargets: [Target] = [.target(name: "TamgaObjC", dependencies: ["Tamga"])]
#else
let objcProducts: [Product] = []
let objcTargets: [Target] = []
#endif

let package = Package(
    name: "Tamga",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
    ],
    products: [
        .library(name: "Tamga", targets: ["Tamga"]),
    ] + objcProducts,
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.2.0"),
    ],
    targets: [
        .target(
            name: "Tamga",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "CryptoExtras", package: "swift-crypto"),
            ]
        ),
        .testTarget(
            name: "TamgaTests",
            dependencies: [
                "Tamga",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "CryptoExtras", package: "swift-crypto"),
            ],
            // Real `.machine` files produced by the tamga-api server's own
            // `encode_machine_file`, plus the `manifest.json` describing them.
            // Bundled as a resource so CI is self-contained and needs no
            // network or server checkout.
            //
            // These are deliberately NOT generated by this repo. Every SDK in
            // this fleet previously tested its machine-file verifier against a
            // file it had encoded itself, which reproduced its own misreading
            // of the wire format on both sides and kept CI green while no SDK
            // could open anything the server actually emitted. See
            // Tests/TamgaTests/Fixtures/MachineFiles/PROVENANCE.md.
            resources: [
                .copy("Fixtures/MachineFiles"),
                // The shared fingerprint vectors, byte-identical to the copy
                // every other SDK in the fleet tests against. Copied in so the
                // suite runs offline, and NOT generated here: a vector an SDK
                // produced can only prove that SDK agrees with itself.
                .copy("Fixtures/Fingerprint"),
                // The cross-SDK golden vectors for signed validation responses
                // and offline proofs v2, byte-identical to the copies in
                // docs/plans/2026-11-30-security-hardening/vectors. Produced by
                // that folder's gen_vectors.py, never by this repo.
                .copy("Fixtures/Vectors"),
                // The shared hardware-fingerprint vectors (scheme tamga-hw-v1),
                // byte-identical to the frozen copy in
                // docs/plans/2026-12-02-hardware-fingerprint/vectors. Produced by
                // that folder's generate/, never by this repo.
                .copy("Fixtures/Hardware")
            ]
        ),
    ] + objcTargets
)
