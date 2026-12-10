// swift-tools-version:6.2
import PackageDescription

// A standalone program that prints the hardware fingerprint of the machine it
// runs on. It lives in its own package so the SDK's published products stay
// unchanged.
let package = Package(
    name: "hwfp",
    platforms: [.macOS(.v26)],
    dependencies: [.package(name: "tamga-swift", path: "../..")],
    targets: [
        .executableTarget(
            name: "hwfp",
            dependencies: [.product(name: "Tamga", package: "tamga-swift")]
        )
    ]
)
