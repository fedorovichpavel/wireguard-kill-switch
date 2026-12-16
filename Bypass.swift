import AppKit
import Darwin
import SwiftUI

struct BypassView: View {
    @State private var draft = ""
    @State private var baseline: Data?
    @State private var message = ""
    @State private var busy = false
    @State private var confirmApply = false
    @State private var confirmRemove = false
    @State private var confirmReload = false
    @State private var proxy = ProxyStatus.unknown
    @State private var proxyNote = ""

    nonisolated private static let proxyPort = 10808
    private var domains: URL { GuardFiles.directory.appendingPathComponent("domains.txt") }
    private var dirty: Bool { baseline.map { $0 != Data(draft.utf8) } ?? false }

    var body: some View {
        TabView {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Домены и IPv4").font(.headline)
                    Text("По одному точному домену или IPv4 на строку. При применении домены разрешаются в IPv4 и для этих адресов создаются маршруты через обычное интернет-подключение.")
                        .foregroundStyle(.secondary)
                    TextEditor(text: $draft)
                        .font(.system(.body, design: .monospaced))
                        .border(.secondary.opacity(0.35))
                        .frame(minHeight: 140)
                        .accessibilityLabel("Список доменов и IPv4")
                        .disabled(baseline == nil || busy)
                    HStack {
                        Button("Перечитать список") {
                            if dirty { confirmReload = true } else { loadList() }
                        }
                        Button("Сохранить") { save() }.disabled(!dirty)
                        Button("Применить сейчас…") { prepareApply() }
                            .disabled(dirty || baseline == nil)
                        Button("Снять маршруты…") { confirmRemove = true }
                    }
                    .disabled(busy)
                    Text("Маршруты действуют для всего Mac. Если IP домена или сеть изменились, примените список заново. Для применения и снятия маршрутов нужны права администратора.")
                        .foregroundStyle(.secondary)
                    if !message.isEmpty { Text(message).textSelection(.enabled) }
                }
                .padding()
            }
            .tabItem { Text("Домены и IPv4") }

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Прямое подключение через SOCKS5").font(.headline)
                    Text("Прокси отправляет переданный ему трафик напрямую через обычное интернет-подключение, в обход WireGuard.")
                    LabeledContent("Пользовательская служба", value: proxy.rawValue)
                    LabeledContent("Адрес прокси", value: "127.0.0.1:\(Self.proxyPort)")
                    HStack {
                        Button("Включить") { proxyAction(.enable) }
                        Button("Остановить") { proxyAction(.stop) }
                        Button("Перезапустить") { proxyAction(.restart) }
                            .disabled(proxy == .unloaded || proxy == .unknown)
                        Button("Обновить") { proxyAction(.refresh) }
                    }
                    .disabled(busy)
                    Button("Открыть журнал прокси") {
                        openProxyLog()
                    }
                    if !proxyNote.isEmpty { Text(proxyNote).textSelection(.enabled) }
                    Text("В настройках нужного приложения выберите SOCKS5 и укажите адрес 127.0.0.1, порт \(Self.proxyPort). Если приложение поддерживает DNS через прокси, включите эту опцию. Настройка действует на трафик, который приложение передаёт прокси.")
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
            }
            .tabItem { Text("Прокси без VPN") }
        }
        .onAppear {
            if baseline == nil { loadList() }
            if !busy { proxyAction(.refresh) }
        }
        .confirmationDialog("Запустить обработку сохранённого списка?", isPresented: $confirmApply) {
            Button("Запустить") { apply() }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("macOS запросит права администратора, чтобы применить обход по IPv4 для всего Mac.")
        }
        .confirmationDialog("Снять маршруты, добавленные WireGuard Control?", isPresented: $confirmRemove) {
            Button("Снять маршруты", role: .destructive) { changeRoutes(remove: true) }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("macOS запросит права администратора.")
        }
        .confirmationDialog("Перечитать файл и сбросить несохранённые правки?", isPresented: $confirmReload) {
            Button("Перечитать", role: .destructive) { loadList() }
            Button("Отмена", role: .cancel) {}
        }
    }

    private func loadList() {
        do {
            let bytes = try snapshot()
            guard let text = String(data: bytes, encoding: .utf8) else {
                throw BypassError("Файл списка должен быть в UTF-8.")
            }
            baseline = bytes
            draft = text
            message = ""
        } catch {
            message = error.localizedDescription
        }
    }

    private func snapshot() throws -> Data {
        do {
            return try Data(contentsOf: domains)
        } catch CocoaError.fileReadNoSuchFile {
            return Data()
        }
    }

    private func checkSnapshot() throws {
        guard let baseline, try snapshot() == baseline else {
            throw BypassError("Файл изменился вне приложения. Скопируйте свои правки и перечитайте список.")
        }
    }

    private func save() {
        do {
            try PortableRoutes.validate(draft)
            try checkSnapshot()
            try Self.makeSupportDirectory()
            let bytes = Data(draft.utf8)
            try bytes.write(to: domains, options: .atomic)
            baseline = bytes
            message = "Список сохранён."
        } catch {
            message = error.localizedDescription
        }
    }

    private func prepareApply() {
        do {
            try PortableRoutes.validate(draft)
            try checkSnapshot()
            confirmApply = true
        } catch {
            message = error.localizedDescription
        }
    }

    private func apply() {
        do { try checkSnapshot() } catch {
            message = error.localizedDescription
            return
        }
        changeRoutes(remove: false)
    }

    private func changeRoutes(remove: Bool) {
        let text = draft
        busy = true
        Task {
            defer { busy = false }
            do {
                message = try await Task.detached {
                    if remove { return try PortableRoutes.remove() }
                    return try PortableRoutes.apply(text)
                }.value
            } catch {
                message = error.localizedDescription
            }
        }
    }

    private func openProxyLog() {
        if !NSWorkspace.shared.open(Self.proxyLog) {
            proxyNote = "Не удалось открыть журнал прокси."
        }
    }

    private func proxyAction(_ action: ProxyAction) {
        busy = true
        proxy = .unknown
        proxyNote = "Проверяется состояние службы…"
        Task {
            defer { busy = false }
            let result = await Task.detached {
                var note = ""
                do { try Self.changeProxy(action) } catch { note = error.localizedDescription }
                do {
                    return (try Self.proxyStatus(), note)
                } catch {
                    return (ProxyStatus.unknown, [note, error.localizedDescription].filter { !$0.isEmpty }.joined(separator: "\n"))
                }
            }.value
            proxy = result.0
            proxyNote = result.1
        }
    }

    private enum ProxyAction: Sendable { case enable, stop, restart, refresh }

    private enum ProxyStatus: String, Sendable {
        case running = "Запущена"
        case waitingForListener = "Процесс запущен, порт пока не слушает"
        case loaded = "Загружена, процесс не запущен"
        case unloaded = "Не загружена"
        case unknown = "Неизвестно"
    }

    nonisolated private static var proxyDomain: String { "gui/\(getuid())" }
    nonisolated private static var proxyLabel: String { "local.wireguard-kill-switch.socks" }
    nonisolated private static var proxyLog: URL { GuardFiles.directory.appendingPathComponent("socks.log") }

    nonisolated private static func proxyStatus() throws -> ProxyStatus {
        let result = try launchctl(["print", "\(proxyDomain)/\(proxyLabel)"])
        if result.status == 0 {
            let lines = result.output.split(whereSeparator: \.isNewline)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard lines.contains("state = running") else { return .loaded }
            guard let process = lines.first(where: { $0.hasPrefix("pid = ") }),
                  let pid = Int32(process.dropFirst("pid = ".count)), pid > 1 else {
                return .waitingForListener
            }
            let listener = try run("/usr/sbin/lsof", ["-nP", "-a", "-p", String(pid),
                                                      "-iTCP@127.0.0.1:\(proxyPort)", "-sTCP:LISTEN"])
            return listener.status == 0 ? .running : .waitingForListener
        }
        if result.output.contains("Could not find service") { return .unloaded }
        try result.requireSuccess()
        return .unknown
    }

    nonisolated private static func changeProxy(_ action: ProxyAction) throws {
        let proxyTarget = "\(proxyDomain)/\(proxyLabel)"
        switch action {
        case .enable:
            let current = try proxyStatus()
            let plist = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/LaunchAgents/\(proxyLabel).plist")
            if current == .unloaded { try installProxyPlist(at: plist) }
            try launchctl(["enable", proxyTarget]).requireSuccess()
            if current == .unloaded {
                try launchctl(["bootstrap", proxyDomain, plist.path]).requireSuccess()
            } else if current == .loaded {
                try launchctl(["kickstart", proxyTarget]).requireSuccess()
            }
        case .stop:
            let current = try proxyStatus()
            try launchctl(["disable", proxyTarget]).requireSuccess()
            if current != .unloaded {
                try launchctl(["bootout", proxyTarget]).requireSuccess()
            }
        case .restart:
            try launchctl(["kickstart", "-k", proxyTarget]).requireSuccess()
        case .refresh:
            break
        }
    }

    nonisolated private static func makeSupportDirectory() throws {
        try FileManager.default.createDirectory(at: GuardFiles.directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
    }

    nonisolated private static func installProxyPlist(at plist: URL) throws {
        guard let script = Bundle.main.url(forResource: "socks-proxy", withExtension: "py") else {
            throw BypassError("В приложении отсутствует встроенная служба SOCKS5. Переустановите приложение.")
        }
        try makeSupportDirectory()
        try FileManager.default.createDirectory(at: plist.deletingLastPathComponent(), withIntermediateDirectories: true)
        let config: [String: Any] = [
            "Label": proxyLabel,
            "ProgramArguments": ["/usr/bin/python3", script.path, "--port", String(proxyPort)],
            "AssociatedBundleIdentifiers": GuardFiles.appBundleID,
            "KeepAlive": true,
            "ThrottleInterval": 5,
            "ProcessType": "Background",
            "StandardOutPath": proxyLog.path,
            "StandardErrorPath": proxyLog.path,
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: config, format: .xml, options: 0)
        try data.write(to: plist, options: .atomic)
    }

    nonisolated private static func launchctl(_ arguments: [String]) throws -> CommandResult {
        try run("/bin/launchctl", arguments)
    }

    nonisolated private static func run(_ path: String, _ arguments: [String]) throws -> CommandResult {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = pipe
        var environment = ProcessInfo.processInfo.environment
        environment["LC_ALL"] = "C"
        process.environment = environment
        try process.run()
        let output = try pipe.fileHandleForReading.readToEnd() ?? Data()
        process.waitUntilExit()
        return CommandResult(status: process.terminationStatus, output: String(decoding: output, as: UTF8.self))
    }

    private struct CommandResult: Sendable {
        let status: Int32
        let output: String

        func requireSuccess() throws {
            guard status == 0 else {
                let detail = output.trimmingCharacters(in: .whitespacesAndNewlines)
                throw BypassError(detail.isEmpty ? "Команда завершилась с кодом \(status)." : detail)
            }
        }
    }

    private struct BypassError: LocalizedError {
        let message: String
        var errorDescription: String? { message }
        init(_ message: String) { self.message = message }
    }
}
