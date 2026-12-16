import Darwin
import Foundation

enum GuardFiles {
    private static let environment = ProcessInfo.processInfo.environment
    private static let testDirectory = environment["WIREGUARD_GUARD_TEST_DIR"]

    static let directory = testDirectory.map { URL(fileURLWithPath: $0, isDirectory: true) }
        ?? FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/WireGuard Control", isDirectory: true)
    static let config = directory.appendingPathComponent("settings.json")
    static let heartbeat = directory.appendingPathComponent("heartbeat.json")
    static let guardLabel = "local.wireguard-kill-switch.guard"
    static let supervisorLabel = "local.wireguard-kill-switch.supervisor"
    static let appBundleID = "local.wireguard-kill-switch.settings"
    static let agentVersion = 3

    static func load<T: Decodable>(_ type: T.Type, from url: URL) throws -> T {
        try JSONDecoder().decode(type, from: Data(contentsOf: url))
    }

    static func save<T: Encodable>(_ value: T, to url: URL) throws {
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try JSONEncoder().encode(value).write(to: url, options: .atomic)
    }
}

struct ProtectedApp: Codable, Hashable, Identifiable {
    let bundleID: String
    let path: String
    let name: String
    var id: String { path }

    static func allows(bundleID: String, path: String) -> Bool {
        let id = bundleID.lowercased()
        return !id.isEmpty
            && !id.hasPrefix("com.wireguard.")
            && !id.hasPrefix("local.wireguard-kill-switch.")
            && !path.hasPrefix("/System/Library/")
            && URL(fileURLWithPath: path).pathExtension.lowercased() == "app"
    }

    init?(url: URL) {
        let canonicalURL = url.standardizedFileURL.resolvingSymlinksInPath()
        guard let bundle = Bundle(url: canonicalURL),
              let bundleID = bundle.bundleIdentifier,
              Self.allows(bundleID: bundleID, path: canonicalURL.path),
              let executable = bundle.executableURL,
              FileManager.default.isExecutableFile(atPath: executable.path) else { return nil }
        self.bundleID = bundleID
        path = canonicalURL.path
        name = (bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (bundle.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? canonicalURL.deletingPathExtension().lastPathComponent
    }
}

struct SettingsConfig: Codable, Equatable {
    var enabled = false
    var apps: [ProtectedApp] = []
    var revision = UUID()
    var profileID: UUID?

    static func load() throws -> SettingsConfig {
        do {
            return try GuardFiles.load(Self.self, from: GuardFiles.config)
        } catch CocoaError.fileReadNoSuchFile {
            return Self(revision: UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)))
        }
    }
}

struct WireGuardProfile: Codable, Equatable {
    let id: UUID
    let name: String

    private static let serviceLine = try! NSRegularExpression(
        pattern: #"^\s*\*?\s*\([^)]*\)\s+([0-9A-Fa-f-]{36})\s+VPN\s+\(com\.wireguard\.macos\)\s+"(.*)"\s+\[VPN:com\.wireguard\.macos\]\s*$"#
    )

    static func parseList(_ output: String) -> [Self] {
        var profiles: [Self] = []
        var seen = Set<UUID>()
        for line in output.components(separatedBy: .newlines) {
            guard let match = serviceLine.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)),
                  let idRange = Range(match.range(at: 1), in: line),
                  let nameRange = Range(match.range(at: 2), in: line),
                  let id = UUID(uuidString: String(line[idRange])),
                  seen.insert(id).inserted else { continue }
            profiles.append(Self(id: id, name: String(line[nameRange])))
        }
        return profiles
    }

    static func monitoringID(savedID: UUID?, profiles: [Self]?) -> UUID? {
        if let savedID { return savedID }
        guard let profiles, profiles.count == 1 else { return nil }
        return profiles[0].id
    }
}

enum TunnelState: String, Codable {
    case connected, disconnected, connecting, disconnecting, unavailable
}

struct GuardHeartbeat: Codable {
    let pid: Int32
    let uptime: TimeInterval
    let revision: UUID
    let tunnel: TunnelState
    let enabled: Bool
    let error: String?
    let profiles: [WireGuardProfile]?
    let profileID: UUID?
    let agentVersion: Int?

    var isFresh: Bool {
        let age = ProcessInfo.processInfo.systemUptime - uptime
        return pid > 1 && age >= 0 && age < 4 && kill(pid, 0) == 0
    }
}
