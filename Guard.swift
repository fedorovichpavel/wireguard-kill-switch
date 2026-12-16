import Darwin
import Foundation

private func boundedCommand(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> String? {
    let task = Process()
    let output = Pipe()
    defer {
        try? output.fileHandleForReading.close()
        try? output.fileHandleForWriting.close()
    }
    task.executableURL = URL(fileURLWithPath: executable)
    task.arguments = arguments
    task.standardInput = FileHandle.nullDevice
    task.standardOutput = output
    task.standardError = FileHandle.nullDevice

    let completed = DispatchSemaphore(value: 0)
    task.terminationHandler = { _ in completed.signal() }
    do {
        try task.run()
        try? output.fileHandleForWriting.close()
    } catch {
        return nil
    }

    if completed.wait(timeout: .now() + timeout) == .timedOut {
        if task.isRunning {
            kill(task.processIdentifier, SIGKILL)
        }
        return nil
    }
    guard task.terminationStatus == 0 else { return nil }
    let data = output.fileHandleForReading.readDataToEndOfFile()
    return String(data: data, encoding: .utf8)
}

private func listWireGuardProfiles() -> [WireGuardProfile]? {
    boundedCommand("/usr/sbin/scutil", ["--nc", "list"], timeout: 1.0)
        .map(WireGuardProfile.parseList)
}

private func tunnelState(for profileID: UUID?) -> TunnelState {
    guard
        let profileID,
        let output = boundedCommand("/usr/sbin/scutil", ["--nc", "status", profileID.uuidString], timeout: 1.0),
        let status = output.split(whereSeparator: \.isNewline).first
    else {
        return .unavailable
    }

    switch status {
    case "Connected": return .connected
    case "Disconnected": return .disconnected
    case "Connecting": return .connecting
    case "Disconnecting": return .disconnecting
    default: return .unavailable
    }
}

private func processPath(_ pid: pid_t) -> String? {
    var bytes = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    let count = bytes.withUnsafeMutableBytes { rawBuffer in
        proc_pidpath(pid, rawBuffer.baseAddress, UInt32(rawBuffer.count))
    }
    guard count > 0 else { return nil }
    return String(cString: bytes)
}

private func matchingProcessError(appPaths: [String]) -> String? {
    guard !appPaths.isEmpty else { return nil }
    let uid = getuid()
    let wordSize = MemoryLayout<pid_t>.stride
    let size = proc_listpids(UInt32(PROC_UID_ONLY), uid, nil, 0)
    guard size > 0 else { return "Не удалось получить список процессов." }

    var processIDs = [pid_t](repeating: 0, count: Int(size) / wordSize + 128)
    let used = processIDs.withUnsafeMutableBytes { rawBuffer in
        proc_listpids(UInt32(PROC_UID_ONLY), uid, rawBuffer.baseAddress, Int32(rawBuffer.count))
    }
    guard used > 0, Int(used) < processIDs.count * wordSize else {
        return "Не удалось получить полный список процессов."
    }

    var signalFailed = false
    for pid in processIDs.prefix(Int(used) / wordSize) where pid > 1 && pid != getpid() {
        guard let executable = processPath(pid), appPaths.contains(where: { executable.hasPrefix($0) }) else {
            continue
        }
        // Check the executable again immediately before signaling in case the process exited.
        guard processPath(pid) == executable else { continue }
        if kill(pid, SIGKILL) != 0 && errno != ESRCH {
            signalFailed = true
        }
    }
    return signalFailed ? "Не все выбранные процессы удалось завершить." : nil
}

private func enforceSettings() -> Never {
    var settings = SettingsConfig()
    var protectedPaths: [String] = []
    var lastPublished: GuardHeartbeat?
    var profiles: [WireGuardProfile]?
    var refreshProfilesAt: TimeInterval = 0

    while true {
        var statusError: String?
        do {
            let loaded = try SettingsConfig.load()
            if loaded != settings {
                protectedPaths = loaded.apps.compactMap { app in
                    guard
                        ProtectedApp.allows(bundleID: app.bundleID, path: app.path),
                        let validated = ProtectedApp(url: URL(fileURLWithPath: app.path)),
                        validated.bundleID == app.bundleID,
                        let processRoot = realpath(validated.path, nil)
                    else { return nil }
                    defer { free(processRoot) }
                    return String(cString: processRoot) + "/"
                }
                settings = loaded
            }
            if protectedPaths.count < settings.apps.count {
                statusError = "Одно или несколько выбранных приложений недоступны."
            }
        } catch {
            statusError = "Не удалось прочитать настройки. Действует последняя загруженная конфигурация."
        }

        if ProcessInfo.processInfo.systemUptime >= refreshProfilesAt {
            profiles = listWireGuardProfiles()
            refreshProfilesAt = ProcessInfo.processInfo.systemUptime + 3
        }
        let profileID = WireGuardProfile.monitoringID(savedID: settings.profileID, profiles: profiles)
        let state = tunnelState(for: profileID)
        if settings.enabled, state != .connected {
            if let enforcementError = matchingProcessError(appPaths: protectedPaths) {
                statusError = enforcementError
            }
        }
        let uptime = ProcessInfo.processInfo.systemUptime
        let current = GuardHeartbeat(
            pid: getpid(),
            uptime: uptime,
            revision: settings.revision,
            tunnel: state,
            enabled: settings.enabled,
            error: statusError,
            profiles: profiles,
            profileID: profileID,
            agentVersion: GuardFiles.agentVersion
        )
        if let old = lastPublished,
           uptime - old.uptime < 0.75,
           old.revision == current.revision,
           old.tunnel == current.tunnel,
           old.profiles == current.profiles,
           old.profileID == current.profileID,
           old.error == current.error {
            Thread.sleep(forTimeInterval: 0.25)
            continue
        }
        do {
            try GuardFiles.save(current, to: GuardFiles.heartbeat)
            lastPublished = current
        } catch {
            FileHandle.standardError.write(Data("Cannot write guard heartbeat.\n".utf8))
            exit(EXIT_FAILURE)
        }
        Thread.sleep(forTimeInterval: 0.25)
    }
}

private func superviseGuard() -> Never {
    let target = "gui/\(getuid())/\(GuardFiles.guardLabel)"
    Thread.sleep(forTimeInterval: 5)
    while true {
        let heartbeat = try? GuardFiles.load(GuardHeartbeat.self, from: GuardFiles.heartbeat)
        if let heartbeat, heartbeat.isFresh {
            Thread.sleep(forTimeInterval: 1)
            continue
        }
        if boundedCommand("/bin/launchctl", ["kickstart", "-k", target], timeout: 3) == nil {
            FileHandle.standardError.write(Data("Cannot restart guard via launchctl.\n".utf8))
        }
        Thread.sleep(forTimeInterval: 5)
    }
}

@main
struct GuardMain {
    static func main() {
        switch CommandLine.arguments.dropFirst().first {
        case "--probe":
            let config = try? SettingsConfig.load()
            let id = WireGuardProfile.monitoringID(savedID: config?.profileID, profiles: listWireGuardProfiles())
            print(tunnelState(for: id).rawValue)
        case "--supervise":
            superviseGuard()
        case nil:
            enforceSettings()
        default:
            exit(EX_USAGE)
        }
    }
}
