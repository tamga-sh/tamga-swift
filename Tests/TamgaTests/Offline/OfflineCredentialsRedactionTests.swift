import Testing

@testable import Tamga

@Suite("Offline credentials redaction")
struct OfflineCredentialsRedactionTests {
    @Test("neither the licence key nor the fingerprint appears in any textual form")
    func redacted() {
        let credentials = OfflineCredentials(licenseKey: "SECRET-LICENSE-KEY", fingerprint: "SECRET-FINGERPRINT")
        let forms = [
            String(describing: credentials), String(reflecting: credentials), "\(credentials)",
            String(describing: Mirror(reflecting: credentials).children.map { "\($0.label ?? "")=\($0.value)" })
        ]
        for form in forms {
            #expect(!form.contains("SECRET-LICENSE-KEY"), "\(form)")
            #expect(!form.contains("SECRET-FINGERPRINT"), "\(form)")
        }
    }
}
