import Foundation
import Testing

@testable import Tamga

/// Decodable models of the frozen vector files, with the SDK-side helpers the tests share.

struct PlaceholderFile: Decodable, Sendable {
    struct Lists: Decodable, Sendable {
        let uuids: [String]
        let strings: [String]
    }

    struct Case: Decodable, Sendable, CustomStringConvertible {
        let name: String
        let kind: String
        let value: String
        let expect: String
        var description: String { name }
    }

    let lists: Lists
    let cases: [Case]
    static let load = HWVectors.load(PlaceholderFile.self, "placeholders.json")
}

struct NormaliseCase: Decodable, Sendable, CustomStringConvertible {
    let name: String
    let kind: String
    let input: String?
    let inputHex: String?
    let version: [Int]?
    let expect: VExpect
    var description: String { name }

    private enum CodingKeys: String, CodingKey {
        case name, kind, input, version, expect
        case inputHex = "input_hex"
    }

    static let all: [NormaliseCase] = {
        struct File: Decodable { let cases: [NormaliseCase] }
        return HWVectors.load(File.self, "normalise.json")?.cases ?? []
    }()

    var inputBytes: [UInt8] { inputHex.map(HWVectors.bytes(hex:)) ?? Array((input ?? "").utf8) }
}

struct UdevCase: Decodable, Sendable, CustomStringConvertible {
    let name: String
    let text: String?
    let textHex: String?
    let expect: VExpect
    var description: String { name }

    private enum CodingKeys: String, CodingKey {
        case name, text, expect
        case textHex = "text_hex"
    }

    static let all: [UdevCase] = {
        struct File: Decodable { let cases: [UdevCase] }
        return HWVectors.load(File.self, "linux-udev.json")?.cases ?? []
    }()
}

struct SMBIOSExpect: Decodable, Sendable {
    let systemUUID: VExpect
    let systemSerial: VExpect
    let boardSerial: VExpect

    private enum CodingKeys: String, CodingKey {
        case systemUUID = "system_uuid", systemSerial = "system_serial", boardSerial = "board_serial"
    }

    func check(_ fields: SMBIOSFields) -> [String] {
        var problems: [String] = []
        if !systemUUID.matches(fields.systemUUID) { problems.append("uuid \(fields.systemUUID.summary)") }
        if !systemSerial.matches(fields.systemSerial) {
            problems.append("system serial \(fields.systemSerial.summary)")
        }
        if !boardSerial.matches(fields.boardSerial) { problems.append("board serial \(fields.boardSerial.summary)") }
        return problems
    }
}

struct SMBIOSCase: Decodable, Sendable, CustomStringConvertible {
    let name: String
    let version: [Int]
    let tableHex: String
    let expect: SMBIOSExpect
    var description: String { name }

    private enum CodingKeys: String, CodingKey {
        case name, version, expect
        case tableHex = "table_hex"
    }

    static let all: [SMBIOSCase] = {
        struct File: Decodable { let cases: [SMBIOSCase] }
        return HWVectors.load(File.self, "smbios.json")?.cases ?? []
    }()
}

struct SMBIOSRawCase: Decodable, Sendable, CustomStringConvertible {
    let name: String
    let rawHex: String
    let expect: SMBIOSExpect
    var description: String { name }

    private enum CodingKeys: String, CodingKey {
        case name, expect
        case rawHex = "raw_hex"
    }

    static let all: [SMBIOSRawCase] = {
        struct File: Decodable { let cases: [SMBIOSRawCase] }
        return HWVectors.load(File.self, "smbios-raw.json")?.cases ?? []
    }()
}

struct WindowsDescriptorCase: Decodable, Sendable, CustomStringConvertible {
    let name: String
    let bufferHex: String
    let expect: VExpect
    var description: String { name }

    private enum CodingKeys: String, CodingKey {
        case name, expect
        case bufferHex = "buffer_hex"
    }
}

struct WindowsExtentsExpect: Decodable, Sendable {
    let diskNumber: UInt32?
    let reason: String?

    private enum CodingKeys: String, CodingKey {
        case reason
        case diskNumber = "disk_number"
    }
}

struct WindowsExtentsCase: Decodable, Sendable, CustomStringConvertible {
    let name: String
    let bufferHex: String
    let expect: WindowsExtentsExpect
    var description: String { name }

    private enum CodingKeys: String, CodingKey {
        case name, expect
        case bufferHex = "buffer_hex"
    }
}

struct WindowsAdapterEntry: Decodable, Sendable {
    let adapterName: String
    let ifType: Int
    let physicalAddressHex: String

    private enum CodingKeys: String, CodingKey {
        case adapterName = "adapter_name", ifType = "if_type"
        case physicalAddressHex = "physical_address_hex"
    }
}

struct WindowsAdaptersCase: Decodable, Sendable, CustomStringConvertible {
    let name: String
    let adapters: [WindowsAdapterEntry]
    let expect: VExpect
    var description: String { name }
}

struct WindowsBuffersFile: Decodable, Sendable {
    let storageDescriptors: [WindowsDescriptorCase]
    let diskExtents: [WindowsExtentsCase]
    let adapters: [WindowsAdaptersCase]
    static let load = HWVectors.load(WindowsBuffersFile.self, "windows-buffers.json")

    private enum CodingKeys: String, CodingKey {
        case adapters
        case storageDescriptors = "storage_descriptors", diskExtents = "disk_extents"
    }
}

struct HashFile: Decodable, Sendable {
    struct Vector: Decodable, Sendable, CustomStringConvertible {
        let name: String
        let namespace: String
        let source: String
        let strength: String
        let value: String
        let canonical: String
        let fingerprint: String
        var description: String { name }
    }

    struct Invalid: Decodable, Sendable, CustomStringConvertible {
        let name: String
        let namespace: String
        let source: String
        let value: String
        let expect: String
        var description: String { name }
    }

    let vectors: [Vector]
    let invalidNamespaces: [Invalid]
    static let load = HWVectors.load(HashFile.self, "hardware-fingerprint.json")

    private enum CodingKeys: String, CodingKey {
        case vectors
        case invalidNamespaces = "invalid_namespaces"
    }
}

struct MetadataCase: Decodable, Sendable, CustomStringConvertible {
    struct Input: Decodable, Sendable {
        let kind: String
        let source: String?
        let strength: String?
        let value: String?
    }

    struct Expect: Decodable, Sendable {
        let metadata: [String: JSONValue]?
        let error: String?
    }

    let name: String
    let input: Input
    let callerMetadata: [String: JSONValue]?
    let expect: Expect
    var description: String { name }

    private enum CodingKeys: String, CodingKey {
        case name, input, expect
        case callerMetadata = "caller_metadata"
    }

    static let all: [MetadataCase] = {
        struct File: Decodable { let cases: [MetadataCase] }
        return HWVectors.load(File.self, "metadata.json")?.cases ?? []
    }()
}

struct LinuxTreeDetect: Decodable, Sendable {
    let name: String
    let namespace: String
    let sources: [String]?
    let allowOsInstallIds: Bool
    let expect: DetectExpect

    private enum CodingKeys: String, CodingKey {
        case name, namespace, sources, expect
        case allowOsInstallIds = "allow_os_install_ids"
    }
}

struct LinuxTree: Decodable, Sendable, CustomStringConvertible {

    let name: String
    let dirs: [String]
    let files: [String: String]
    let filesHex: [String: String]?
    let symlinks: [String: String]
    let expect: [String: VExpect]
    let detect: [LinuxTreeDetect]?
    var description: String { name }

    private enum CodingKeys: String, CodingKey {
        case name, dirs, files, symlinks, expect, detect
        case filesHex = "files_hex"
    }

    static let all: [LinuxTree] = {
        let folder = HWVectors.root.appendingPathComponent("linux-tree")
        let names = ((try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []).sorted()
        return names.filter { $0.hasSuffix(".json") }.compactMap { name in
            (try? Data(contentsOf: folder.appendingPathComponent(name)))
                .flatMap { try? JSONDecoder().decode(LinuxTree.self, from: $0) }
        }
    }()

    /// Builds the fake root: `dirs`, then `files`, then `symlinks`, exactly as the vectors' README says.
    func materialise() throws -> URL {
        let parent = FileManager.default.temporaryDirectory.appendingPathComponent("tamga-hw-\(UUID().uuidString)")
        let root = parent.appendingPathComponent("root", isDirectory: true)
        let manager = FileManager.default
        try manager.createDirectory(at: root, withIntermediateDirectories: true)
        for dir in dirs {
            try manager.createDirectory(at: root.appendingPathComponent(dir), withIntermediateDirectories: true)
        }
        for (path, text) in files {
            try write(Data(text.utf8), to: root.appendingPathComponent(path))
        }
        for (path, hex) in filesHex ?? [:] {
            try write(Data(HWVectors.bytes(hex: hex)), to: root.appendingPathComponent(path))
        }
        for (path, target) in symlinks {
            let link = root.appendingPathComponent(path)
            try manager.createDirectory(at: link.deletingLastPathComponent(), withIntermediateDirectories: true)
            try manager.createSymbolicLink(atPath: link.path, withDestinationPath: target)
        }
        return root
    }

    /// Removes a tree made by `materialise()` together with its unique parent directory.
    static func discard(_ root: URL) {
        try? FileManager.default.removeItem(at: root.deletingLastPathComponent())
    }

    private func write(_ data: Data, to url: URL) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: url)
    }
}

struct DetectorCase: Decodable, Sendable, CustomStringConvertible {
    let name: String
    let platform: String
    let namespace: String
    let sources: [String]?
    let allowOsInstallIds: Bool
    let readers: [String: VExpect]
    let expect: DetectExpect
    var description: String { name }

    private enum CodingKeys: String, CodingKey {
        case name, platform, namespace, sources, readers, expect
        case allowOsInstallIds = "allow_os_install_ids"
    }

    static let all: [DetectorCase] = {
        struct File: Decodable { let cases: [DetectorCase] }
        return HWVectors.load(File.self, "detector.json")?.cases ?? []
    }()
}
