import Testing

@testable import Tamga

@Suite("Offline credentials redaction")
struct OfflineCredentialsRedactionTests {
    @Test("neither the licence key nor the fingerprint appears in any textual form")
    func redacted() {
        let credentials = OfflineCredentials(licenseKey: "SECRET-LICENSE-KEY", fingerprint: "SECRET-FINGERPRINT")
        let forms = [
            String(describing: credentials), String(reflecting: credentials), "\(credentials)",
            String(describing: Mirror(reflecting: credentials).children.map { "\($0.label ?? "")=\($0.value)" }),
            dumped(credentials)
        ]
        for form in forms {
            #expect(!form.contains("SECRET-LICENSE-KEY"), "\(form)")
            #expect(!form.contains("SECRET-FINGERPRINT"), "\(form)")
        }
    }

    @Test("the fingerprint value appears in no textual form either")
    func fingerprintRedacted() {
        let fingerprint = OfflineFingerprint(custom: "SECRET-DEVICE-VALUE")
        for form in [String(describing: fingerprint), String(reflecting: fingerprint), dumped(fingerprint)] {
            #expect(!form.contains("SECRET-DEVICE-VALUE"), "\(form)")
        }
        #expect(fingerprint == OfflineFingerprint(custom: "SECRET-DEVICE-VALUE"))
    }

    private func dumped(_ value: some Any) -> String {
        var output = ""
        dump(value, to: &output)
        return output
    }
}
