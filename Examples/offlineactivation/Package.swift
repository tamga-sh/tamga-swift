// swift-tools-version:6.2
import PackageDescription

// A standalone program that walks the offline (air-gapped) activation flow on one machine:
// request, import, verify, deactivate. It lives in its own package so the SDK's published
// products stay unchanged.
let package = Package(
    name: "offlineactivation",
    platforms: [.macOS(.v26)],
    dependencies: [.package(name: "tamga-swift", path: "../..")],
    targets: [
        .executableTarget(
            name: "offlineactivation",
            dependencies: [.product(name: "Tamga", package: "tamga-swift")]
        )
    ]
)
