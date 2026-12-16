import AppKit
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers

@main
final class Settings: NSObject, NSApplicationDelegate, NSTableViewDataSource, NSTableViewDelegate {
    private var saved = SettingsConfig()
    private var apps: [ProtectedApp] = []
    private var configReadError: String?
    private var hasSavedConfig = false
    private var draftProfileID: UUID?
    private var renderedProfiles: [WireGuardProfile]?
    private var renderedProfileID: UUID?
    private var window: NSWindow!
    private var timer: Timer?
    private let tunnelLabel = NSTextField(labelWithString: "")
    private let profilePicker = NSPopUpButton()
    private let workerLabel = NSTextField(labelWithString: "")
    private let applyLabel = NSTextField(wrappingLabelWithString: "")
    private let emptyLabel = NSTextField(labelWithString: "Нет выбранных приложений")
    private let table = NSTableView()
    private let enabled = NSButton(checkboxWithTitle: "Завершать выбранные приложения при потере туннеля", target: nil, action: nil)
    private let remove = NSButton(title: "Удалить", target: nil, action: nil)
    private let apply = NSButton(title: "Применить", target: nil, action: nil)
    private let repair = NSButton(title: "Настроить…", target: nil, action: nil)
    private var checkingServices = false
    private var serviceRegistrationError: String?

    static func main() {
        let app = NSApplication.shared
        let delegate = Settings()
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        withExtendedLifetime(delegate) { app.run() }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        do {
            saved = try SettingsConfig.load()
            hasSavedConfig = FileManager.default.fileExists(atPath: GuardFiles.config.path)
        } catch {
            configReadError = "Не удалось прочитать настройки. \(error.localizedDescription)"
        }

        apps = saved.apps
        draftProfileID = saved.profileID
        enabled.state = saved.enabled ? .on : .off
        buildWindow()
        if ProcessInfo.processInfo.environment["WIREGUARD_GUARD_TEST_DIR"] == nil {
            registerServices()
        }
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            self?.refresh()
        }
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApplication.shared.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    private func buildWindow() {
        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 550, height: 495),
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        window.title = "WireGuard Control"
        let tabs = NSTabView()
        tabs.translatesAutoresizingMaskIntoConstraints = false
        let wrapper = window.contentView!
        wrapper.addSubview(tabs)
        NSLayoutConstraint.activate([
            tabs.topAnchor.constraint(equalTo: wrapper.topAnchor, constant: 8),
            tabs.bottomAnchor.constraint(equalTo: wrapper.bottomAnchor, constant: -12),
            tabs.leadingAnchor.constraint(equalTo: wrapper.leadingAnchor, constant: 12),
            tabs.trailingAnchor.constraint(equalTo: wrapper.trailingAnchor, constant: -12)
        ])
        let content = NSView()
        let protection = NSTabViewItem(identifier: "protection")
        protection.label = "Защита"
        protection.view = content
        tabs.addTabViewItem(protection)
        let bypass = NSTabViewItem(identifier: "bypass")
        bypass.label = "Обход VPN"
        bypass.view = NSHostingView(rootView: BypassView())
        tabs.addTabViewItem(bypass)
        let heading = NSTextField(labelWithString: "Защита приложений")
        heading.font = .systemFont(ofSize: 22, weight: .semibold)
        let tunnel = NSTextField(labelWithString: "Туннель WireGuard")
        tunnel.font = .systemFont(ofSize: 13, weight: .semibold)
        profilePicker.target = self
        profilePicker.action = #selector(profileChanged)
        profilePicker.setAccessibilityLabel("Туннель WireGuard")
        let profileControl = NSStackView(views: [tunnel, profilePicker])
        profileControl.spacing = 8
        repair.target = self
        repair.action = #selector(repairServices)
        repair.controlSize = .small
        let workerStatus = NSStackView(views: [workerLabel, repair])
        workerStatus.spacing = 8
        let status = NSStackView(views: [profileControl, tunnelLabel, workerStatus])
        status.orientation = .vertical
        status.alignment = .leading
        status.spacing = 4

        enabled.target = self
        enabled.action = #selector(editChanged)
        let section = NSTextField(labelWithString: "Выбранные приложения")
        section.font = .systemFont(ofSize: 13, weight: .semibold)
        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("App"))
        table.addTableColumn(column)
        table.headerView = nil
        table.usesAlternatingRowBackgroundColors = true
        table.allowsMultipleSelection = true
        table.rowHeight = 32
        table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        table.dataSource = self
        table.delegate = self
        table.setAccessibilityLabel("Выбранные приложения")
        let scroll = NSScrollView()
        scroll.borderType = .bezelBorder
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.documentView = table
        let list = NSView()
        list.addSubview(scroll)
        list.addSubview(emptyLabel)
        scroll.translatesAutoresizingMaskIntoConstraints = false
        emptyLabel.translatesAutoresizingMaskIntoConstraints = false
        emptyLabel.textColor = .secondaryLabelColor
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: list.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: list.bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: list.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: list.trailingAnchor),
            emptyLabel.centerXAnchor.constraint(equalTo: list.centerXAnchor),
            emptyLabel.centerYAnchor.constraint(equalTo: list.centerYAnchor),
            list.heightAnchor.constraint(equalToConstant: 140)
        ])

        let add = NSButton(title: "Добавить…", target: self, action: #selector(addApps))
        remove.target = self
        remove.action = #selector(removeApps)
        apply.target = self
        apply.action = #selector(applyChanges)
        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let controls = NSStackView(views: [add, remove, spacer, apply])
        controls.spacing = 8

        applyLabel.font = .systemFont(ofSize: 12)
        let footer = NSTextField(wrappingLabelWithString:
            "Защита только завершает процессы. До их завершения возможна кратковременная передача трафика. Статус WireGuard не проверяет доступность удалённого узла."
        )
        footer.font = .systemFont(ofSize: 11)
        footer.textColor = .secondaryLabelColor
        let stack = NSStackView(views: [heading, status, enabled, section, list, controls, applyLabel, footer])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 9
        stack.setCustomSpacing(13, after: heading)
        stack.setCustomSpacing(14, after: status)
        stack.setCustomSpacing(13, after: enabled)
        stack.setCustomSpacing(6, after: section)
        stack.setCustomSpacing(13, after: applyLabel)
        stack.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 22),
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 18),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -18),
            list.widthAnchor.constraint(equalTo: stack.widthAnchor),
            controls.widthAnchor.constraint(equalTo: stack.widthAnchor),
            applyLabel.widthAnchor.constraint(equalTo: stack.widthAnchor),
            footer.widthAnchor.constraint(equalTo: stack.widthAnchor),
            profilePicker.widthAnchor.constraint(lessThanOrEqualToConstant: 330)
        ])
    }

    private var hasEdits: Bool {
        (enabled.state == .on) != saved.enabled || apps != saved.apps || draftProfileID != saved.profileID
    }

    private func registerServices(showSettingsOnFailure: Bool = false) {
        guard !checkingServices else { return }
        checkingServices = true
        serviceRegistrationError = nil
        let folder = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        DispatchQueue.global(qos: .utility).async { [weak self] in
            var failure: String?
            let domain = "gui/\(getuid())"
            for label in [GuardFiles.guardLabel, GuardFiles.supervisorLabel] {
                let target = "\(domain)/\(label)"
                let plist = folder.appendingPathComponent(label + ".plist")
                if Self.launchctl(["print", target]) == nil {
                    if label == GuardFiles.guardLabel,
                       let heartbeat = try? GuardFiles.load(GuardHeartbeat.self, from: GuardFiles.heartbeat),
                       heartbeat.isFresh, heartbeat.agentVersion != GuardFiles.agentVersion {
                        failure = Self.launchctl(["kickstart", "-k", target])
                    }
                    continue
                }
                if let error = Self.launchctl(["bootstrap", domain, plist.path]),
                   Self.launchctl(["print", target]) != nil {
                    failure = error
                    break
                }
            }
            let error = failure
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.checkingServices = false
                self.serviceRegistrationError = error
                self.refresh()
                if showSettingsOnFailure, let error {
                    self.showError("Не удалось запустить фоновую службу", error)
                    SMAppService.openSystemSettingsLoginItems()
                }
            }
        }
    }

    private static func launchctl(_ arguments: [String]) -> String? {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = output
        do {
            try process.run()
            try output.fileHandleForWriting.close()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            if process.terminationStatus == 0 { return nil }
            return String(decoding: data, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
        } catch {
            return error.localizedDescription
        }
    }

    @objc private func repairServices() {
        registerServices(showSettingsOnFailure: true)
    }

    private func refresh() {
        let heartbeat = try? GuardFiles.load(GuardHeartbeat.self, from: GuardFiles.heartbeat)
        let fresh = heartbeat.flatMap { $0.isFresh ? $0 : nil }
        let profiles = fresh?.profiles
        let selectedID = WireGuardProfile.monitoringID(savedID: draftProfileID, profiles: profiles)
        renderProfiles(profiles)
        if selectedID == nil, profiles == nil {
            tunnelLabel.stringValue = "Список туннелей недоступен"
        } else if selectedID == nil, profiles?.isEmpty == true {
            tunnelLabel.stringValue = "Создайте туннель в приложении WireGuard"
        } else if selectedID == nil {
            tunnelLabel.stringValue = "Выберите туннель WireGuard"
        } else if fresh == nil {
            tunnelLabel.stringValue = "Статус туннеля недоступен"
        } else if fresh?.profileID != selectedID, draftProfileID == saved.profileID {
            tunnelLabel.stringValue = "Ожидается отчёт о состоянии туннеля"
        } else if fresh?.profileID != selectedID {
            tunnelLabel.stringValue = "Примените выбор, чтобы увидеть статус туннеля"
        } else {
            switch fresh?.tunnel ?? .unavailable {
            case .connected: tunnelLabel.stringValue = "Туннель подключён"
            case .disconnected: tunnelLabel.stringValue = "Туннель отключён"
            case .connecting: tunnelLabel.stringValue = "Туннель подключается"
            case .disconnecting: tunnelLabel.stringValue = "Туннель отключается"
            case .unavailable: tunnelLabel.stringValue = "Статус туннеля недоступен"
            }
        }

        let outdatedGuard = fresh.map { $0.agentVersion != GuardFiles.agentVersion } ?? false
        repair.isHidden = checkingServices || (fresh != nil && !outdatedGuard)
        repair.title = outdatedGuard ? "Обновить…" : "Настроить…"
        switch fresh {
        case _ where outdatedGuard && checkingServices:
            workerLabel.stringValue = "Обновление фоновой службы…"
            workerLabel.textColor = .secondaryLabelColor
        case _ where outdatedGuard:
            workerLabel.stringValue = "Нужно обновить фоновую службу"
            workerLabel.textColor = .systemOrange
        case nil where serviceRegistrationError != nil:
            workerLabel.stringValue = "Не удалось запустить фоновую службу"
            workerLabel.textColor = .systemOrange
        case nil where checkingServices:
            workerLabel.stringValue = "Запуск фоновой службы…"
            workerLabel.textColor = .secondaryLabelColor
        case let worker? where worker.error == nil:
            workerLabel.stringValue = "Фоновая служба работает"
            workerLabel.textColor = .systemGreen
        case _?:
            workerLabel.stringValue = "Ошибка фоновой службы"
            workerLabel.textColor = .systemOrange
        case nil:
            workerLabel.stringValue = "Нет свежего отчёта фоновой службы"
            workerLabel.textColor = .secondaryLabelColor
        }

        applyLabel.textColor = .secondaryLabelColor
        if let configReadError {
            applyLabel.stringValue = configReadError
            applyLabel.textColor = .systemRed
        } else if enabled.state == .on && apps.isEmpty {
            applyLabel.stringValue = "Добавьте хотя бы одно приложение или снимите флажок."
        } else if hasEdits {
            applyLabel.stringValue = "Есть изменения. Нажмите «Применить»."
        } else if let fresh, fresh.error != nil {
            applyLabel.stringValue = "Фоновая служба сообщила об ошибке."
            applyLabel.textColor = .systemOrange
        } else if hasSavedConfig && fresh?.revision == saved.revision && fresh?.enabled == saved.enabled {
            applyLabel.stringValue = saved.enabled ? "Настройки применены. Защита включена." : "Настройки применены. Защита выключена."
        } else if hasSavedConfig {
            applyLabel.stringValue = "Настройки сохранены. Ожидается подтверждение фоновой службы."
        } else {
            applyLabel.stringValue = "Защита выключена."
        }

        let canEnable = !apps.isEmpty && canUseProfile(selectedID, heartbeat: fresh)
        apply.isEnabled = configReadError == nil && hasEdits && (enabled.state != .on || canEnable)
        remove.isEnabled = table.numberOfSelectedRows > 0
        emptyLabel.isHidden = !apps.isEmpty
    }

    private func canUseProfile(_ id: UUID?, heartbeat: GuardHeartbeat?) -> Bool {
        guard let id, let heartbeat, heartbeat.agentVersion == GuardFiles.agentVersion else { return false }
        return heartbeat.profiles?.contains(where: { $0.id == id }) == true
            || (heartbeat.profileID == id && heartbeat.tunnel != .unavailable)
    }

    @objc private func editChanged() { refresh() }

    private func renderProfiles(_ profiles: [WireGuardProfile]?) {
        guard profilePicker.numberOfItems == 0 || profiles != renderedProfiles || draftProfileID != renderedProfileID
        else { return }
        renderedProfiles = profiles
        renderedProfileID = draftProfileID
        let items = profiles ?? []
        profilePicker.removeAllItems()
        profilePicker.menu?.autoenablesItems = false
        if !items.contains(where: { $0.id == draftProfileID }) {
            let placeholder: String
            if draftProfileID != nil {
                placeholder = "Сохранённый туннель"
            } else if items.count == 1, let profile = items.first {
                placeholder = "\(profile.name) (автоматически)"
            } else {
                placeholder = "Выберите туннель"
            }
            profilePicker.addItem(withTitle: placeholder)
            profilePicker.lastItem?.isEnabled = false
        }
        for profile in items {
            let duplicate = items.contains { $0.name == profile.name && $0.id != profile.id }
            let name = profile.name.isEmpty ? profile.id.uuidString : profile.name
            let title = duplicate || profilePicker.item(withTitle: name) != nil
                ? "\(name) (\(profile.id.uuidString.prefix(8)))"
                : name
            profilePicker.addItem(withTitle: title)
            guard let item = profilePicker.lastItem else { continue }
            item.representedObject = profile.id.uuidString
            if profile.id == draftProfileID { profilePicker.select(item) }
        }
        if draftProfileID == nil { profilePicker.selectItem(at: 0) }
        profilePicker.isEnabled = !items.isEmpty
    }

    @objc private func profileChanged() {
        if let identifier = profilePicker.selectedItem?.representedObject as? String {
            draftProfileID = UUID(uuidString: identifier)
        }
        refresh()
    }

    @objc private func addApps() {
        let panel = NSOpenPanel()
        panel.title = "Выбрать приложения"
        panel.prompt = "Добавить"
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        panel.allowedContentTypes = [.applicationBundle]
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        panel.treatsFilePackagesAsDirectories = false
        panel.beginSheetModal(for: window) { response in
            guard response == .OK else { return }
            var invalid: [String] = []
            for url in panel.urls {
                guard let app = ProtectedApp(url: url) else {
                    invalid.append(url.lastPathComponent)
                    continue
                }
                if !self.apps.contains(where: { $0.id == app.id }) { self.apps.append(app) }
            }
            self.table.reloadData()
            self.refresh()
            if !invalid.isEmpty {
                self.showError("Не удалось добавить приложения", invalid.joined(separator: ", "))
            }
        }
    }

    @objc private func removeApps() {
        for index in table.selectedRowIndexes.reversed() { apps.remove(at: index) }
        table.deselectAll(nil)
        table.reloadData()
        refresh()
    }

    @objc private func applyChanges() {
        let heartbeat = try? GuardFiles.load(GuardHeartbeat.self, from: GuardFiles.heartbeat)
        let fresh = heartbeat.flatMap { $0.isFresh ? $0 : nil }
        let profileID = WireGuardProfile.monitoringID(savedID: draftProfileID, profiles: fresh?.profiles)
        guard enabled.state != .on || canUseProfile(profileID, heartbeat: fresh) else { refresh(); return }
        let config = SettingsConfig(enabled: enabled.state == .on, apps: apps, profileID: profileID)
        let tunnelConnected = fresh?.error == nil && fresh?.profileID == config.profileID && fresh?.tunnel == .connected
        guard config.enabled && !tunnelConnected else {
            persist(config)
            return
        }
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Применить настройки при недоступном туннеле?"
        alert.informativeText = "Выбранные приложения могут быть завершены сразу. Несохранённые изменения могут быть потеряны.\n\n"
            + config.apps.map(\.name).joined(separator: ", ")
        alert.addButton(withTitle: "Отмена")
        alert.addButton(withTitle: "Применить")
        alert.beginSheetModal(for: window) { response in
            if response == .alertSecondButtonReturn { self.persist(config) }
        }
    }

    private func persist(_ config: SettingsConfig) {
        do {
            try GuardFiles.save(config, to: GuardFiles.config)
            saved = config
            draftProfileID = config.profileID
            hasSavedConfig = true
            refresh()
        } catch {
            showError("Не удалось сохранить настройки", error.localizedDescription)
        }
    }

    private func showError(_ title: String, _ detail: String) {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = title
        alert.informativeText = detail
        alert.addButton(withTitle: "OK")
        alert.beginSheetModal(for: window)
    }

    func numberOfRows(in tableView: NSTableView) -> Int { apps.count }

    func tableViewSelectionDidChange(_ notification: Notification) {
        remove.isEnabled = table.numberOfSelectedRows > 0
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let app = apps[row]
        let image = NSImageView(image: NSWorkspace.shared.icon(forFile: app.path))
        image.imageScaling = .scaleProportionallyDown
        image.widthAnchor.constraint(equalToConstant: 22).isActive = true
        image.heightAnchor.constraint(equalToConstant: 22).isActive = true
        let name = NSTextField(labelWithString: app.name)
        name.lineBreakMode = .byTruncatingTail
        let cell = NSStackView(views: [image, name])
        cell.edgeInsets = NSEdgeInsets(top: 0, left: 7, bottom: 0, right: 7)
        cell.spacing = 8
        cell.toolTip = app.path
        return cell
    }
}
