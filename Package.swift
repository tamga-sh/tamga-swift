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
//                  offline proofs, signed validation responses), which needs no
//                  network at all. Every crypto primitive (ML-DSA-87 verify with
//                  a FIPS 204 context string, AES-256-GCM open, HKDF-SHA256
//                  derive, SHA-384/SHA-512) is native Swift on apple/swift-crypto
//                  -- see Sources/Tamga/Crypto/. No FFI boundary, no binary target.
//   TamgaObjC   -- Objective-C interop target. Builds and links, but exports no
//                  public interface yet.
//   TamgaTesting -- TEST-ONLY library product: a throwaway ML-DSA-87 signer and
//                  builders for signed licence/machine files, proofs and replies.
//                  Depends on Tamga, never the reverse; reaches the shared encoding
//                  helpers through `package` access, not @testable.
//   TamgaTests, TamgaTestingTests -- Swift Testing (import Testing, NOT XCTest).
//                  The latter uses the public API only.
//
// Until 2026-08-12 this package instead bound to tamga-c (a Rust reference
// implementation exposed through a C ABI) via a TamgaCore binaryTarget +
// CTamgaShim C target. Deliberately replaced with a native reimplementation --
// see CLAUDE.md's "Crypto Architecture" section for why.

// Deployment target: macOS 26 / iOS 26.
//
// Tamga signs everything with ML-DSA-87 (FIPS 204), with a context string per
// signed format. swift-crypto's `Crypto` module re-exports CryptoKit on Apple
// platforms, and CryptoKit's `MLDSA87` -- including
// `isValidSignature(_:for:context:)` -- exists only from macOS 26 / iOS 26.
// There is no pre-26 Apple path: swift-crypto's `CryptoExtras` carries no
// ML-DSA, so an older OS simply has no verifier. Raising the floor is the
// honest way to say that; an `@available` split would ship an SDK that
// compiles on an older OS and cannot verify a single licence there.
//
// Linux: `platforms:` says nothing about Linux. There, swift-crypto's `MLDSA87`
// is its own BoringSSL-backed implementation with the same API, context
// variant included, so the same source verifies on both.
//
// swift-crypto is pinned to the 5.x line, floor 5.2.0: it carries the fixes for
// GHSA-rch3-xxjq-365j (X25519 low-order points) and GHSA-c24m-vphm-p22w (Scrypt
// maxMemory), neither reachable here, but a range that still admits a release
// with a published critical advisory is not something to ship. 5.x declares
// Swift 6.2 as its minimum, hence swift-tools-version 6.2 (Xcode 26 / Swift 6.2
// or newer), which is also the first PackageDescription with `.v26`.
//
// `Crypto` forwards to CryptoKit on Apple platforms, so this is not an extra
// dependency there so much as a portable spelling of the same primitives.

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
        .macOS(.v26),
        .iOS(.v26),
    ],
    products: [
        .library(name: "Tamga", targets: ["Tamga"]),
        // Test-only. Generates a throwaway ML-DSA-87 key and builds signed
        // artefacts in the server's format. Add it to a TEST target only; it
        // is deliberately not a dependency of `Tamga`.
        .library(name: "TamgaTesting", targets: ["TamgaTesting"]),
    ] + objcProducts,
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.2.0"),
    ],
    targets: [
        .target(
            name: "Tamga",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
            ]
        ),
        // Test-only signer. Depends on `Tamga` (never the reverse), reaching the
        // encoding helpers it shares with the verifier through `package` access,
        // not `@testable`, so it builds in a release configuration.
        .target(
            name: "TamgaTesting",
            dependencies: [
                "Tamga",
                .product(name: "Crypto", package: "swift-crypto"),
            ]
        ),
        // Exercises `TamgaTesting` through the public API only (no `@testable`),
        // as an integrator's own test target would.
        .testTarget(
            name: "TamgaTestingTests",
            dependencies: [
                "Tamga",
                "TamgaTesting",
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            resources: [
                // The seed and public key of the shared ML-DSA-87 vector key,
                // extracted byte for byte from Fixtures/Vectors/ml_dsa_vectors.json
                // (produced by tamga-api's independent generator, never by this
                // repo): the known answer for TestSigningKey(seed:).
                .copy("Fixtures/seed-vector.json")
            ]
        ),
        .testTarget(
            name: "TamgaTests",
            dependencies: [
                "Tamga",
                .product(name: "Crypto", package: "swift-crypto"),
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
                // The cross-SDK ML-DSA-87 verify-only vectors (licence and
                // machine files, the wrong-context set, offline proofs v3,
                // signed validation responses), byte-identical to tamga-api's
                // tests/fixtures. Produced there by an independent generator,
                // never by this repo.
                .copy("Fixtures/Vectors"),
                // The shared hardware-fingerprint vectors (scheme tamga-hw-v1),
                // byte-identical to the frozen copy in
                // docs/plans/2026-12-02-hardware-fingerprint/vectors. Produced by
                // that folder's generate/, never by this repo.
                .copy("Fixtures/Hardware"),
                // The shared offline-activation vectors (tor1 requests and .tamga
                // bundles), byte-identical to tamga-api's tests/fixtures and
                // made there by an independent generator. See that folder's
                // PROVENANCE.md; never regenerate them here.
                .copy("Fixtures/Offline")
            ]
        ),
    ] + objcTargets
)
