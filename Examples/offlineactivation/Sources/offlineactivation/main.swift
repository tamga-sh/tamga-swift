import Foundation
import Tamga

// offlineactivation <command> [bundle-file]
//
//   status                    where this machine is in the flow
//   request                   write the activation (or pending) request to ./<name>.req
//   import <bundle-file>      install the bundle the customer brought back
//   verify                    re-verify the installed bundle
//   deactivate                hand the seat back and write the receipt to ./<name>.req
//
// Configuration comes from the environment, never from arguments (a command line is visible to
// every user of the machine):
//   TAMGA_ACCOUNT_ID, TAMGA_PRODUCT_ID   lower-case UUIDs
//   TAMGA_TRUSTED_KEYS                   comma-separated base64 ML-DSA-87 public keys. A real
//                                        application compiles these into the build; they are
//                                        read here only so the example runs against any account.
//   TAMGA_LICENSE_KEY                    the licence key; read from standard input when unset
//   TAMGA_PAGE_URL                       optional console origin, to print the activation page URL

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

func environment(_ name: String) -> String {
    guard let value = ProcessInfo.processInfo.environment[name], !value.isEmpty else {
        fail("set \(name)")
    }
    return value
}

func licenseKey() -> String {
    if let key = ProcessInfo.processInfo.environment["TAMGA_LICENSE_KEY"], !key.isEmpty { return key }
    FileHandle.standardError.write(Data("licence key: ".utf8))
    guard let line = readLine(strippingNewline: true), !line.isEmpty else { fail("no licence key given") }
    return line
}

func write(_ request: OfflineRequest) throws {
    try request.fileBytes.write(to: URL(fileURLWithPath: request.fileName))
    print("wrote \(request.fileName)")
    if let url = request.url { print("or open: \(url)") }
}

func run() throws {
    let arguments = CommandLine.arguments.dropFirst()
    guard let command = arguments.first else { fail("usage: offlineactivation status|request|import|verify|deactivate") }
    let accountId = environment("TAMGA_ACCOUNT_ID")
    let productId = environment("TAMGA_PRODUCT_ID")
    let keys = environment("TAMGA_TRUSTED_KEYS").split(separator: ",").map {
        TamgaSigningKey.mlDsa87(publicKey: String($0))
    }
    let fingerprint = try HardwareFingerprintDetector(namespace: accountId).detect()
    let activator = try OfflineActivator(config: OfflineConfig(
        accountId: accountId, productId: productId, licenseKey: licenseKey(),
        fingerprint: OfflineFingerprint(fingerprint), trustedKeys: keys,
        state: OfflineFileStateBackend(
            directory: OfflineStateDirectory.default(accountId: accountId, productId: productId)),
        pageBaseURL: ProcessInfo.processInfo.environment["TAMGA_PAGE_URL"]))

    switch command {
    case "status":
        // A record that does not open says so; `request` then starts over.
        let status = try activator.status()
        print("state: \(status.state.rawValue), receipt outstanding: \(status.receiptOutstanding)")
    case "request":
        // Look before you create: a request that is already waiting is shown again.
        // A record that does not open (STATE_TAMPERED) is replaced by creating a new request.
        let state = (try? activator.status().state) ?? OfflineState.none
        if state == .pending {
            try write(activator.pendingRequest())
        } else {
            try write(activator.createRequest(.activate, machine: OfflineMachineInfo(hostname: ProcessInfo.processInfo.hostName)))
        }
    case "import":
        guard let path = arguments.dropFirst().first else { fail("import needs a bundle file") }
        let verified = try activator.importBundle(String(contentsOfFile: path, encoding: .utf8))
        print("installed bundle \(verified.bundle.jti), expires \(verified.bundle.expiresAt.map(String.init) ?? "never")")
    case "verify":
        let verified = try activator.verifyInstalled()
        print("licence \(verified.license.license.id) verified at trusted time \(try activator.trustedNow())")
    case "deactivate":
        try write(activator.createDeactivationReceipt())
    default:
        fail("unknown command \(command)")
    }
}

do {
    try run()
} catch let error as TamgaOfflineError {
    fail("\(error.code ?? "error"): \(error.localizedDescription)")
} catch {
    fail("\(error)")
}
