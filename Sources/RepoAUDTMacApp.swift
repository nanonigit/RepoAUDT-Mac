import AppKit
import Foundation
import SwiftUI
import UserNotifications
import WebKit

enum AppNotificationManager {
    private static var queueTimer: DispatchSourceTimer?
    private static let queueFileURL: URL = {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".repoaudt", isDirectory: true)
            .appendingPathComponent("macos_notify_queue.jsonl")
    }()

    static func requestAuthorization() {
        guard Bundle.main.bundleIdentifier != nil else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    static func sendNotification(
        title: String,
        body: String,
        identifierPrefix: String = "repoaudt-notif",
        completion: ((Bool, String) -> Void)? = nil
    ) {
        guard Bundle.main.bundleIdentifier != nil else {
            completion?(false, "バンドルIDが見つかりません")
            return
        }
        let center = UNUserNotificationCenter.current()
        let deliver = {
            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
            content.sound = .default
            let request = UNNotificationRequest(
                identifier: "\(identifierPrefix)-\(UUID().uuidString)",
                content: content,
                trigger: nil
            )
            center.add(request) { error in
                if let error = error {
                    NSLog("Failed to deliver notification: \(error)")
                    completion?(false, "macOS 通知の送信に失敗しました: \(error.localizedDescription)")
                } else {
                    completion?(true, "macOS 通知を送信しました")
                }
            }
        }
        center.getNotificationSettings { settings in
            switch settings.authorizationStatus {
            case .authorized, .provisional, .ephemeral:
                deliver()
            case .notDetermined:
                center.requestAuthorization(options: [.alert, .sound, .badge]) { granted, error in
                    if granted {
                        deliver()
                    } else {
                        let detail = error?.localizedDescription ?? "通知が許可されていません"
                        completion?(false, "macOS 通知が許可されていません（システム設定 > 通知 > RepoAUDT Mac を確認してください）: \(detail)")
                    }
                }
            case .denied:
                completion?(false, "macOS 通知がオフになっています。システム設定 > 通知 > RepoAUDT Mac から許可してください。")
            @unknown default:
                deliver()
            }
        }
    }

    static func sendAnalysisCompleted(title: String, body: String) {
        sendNotification(title: title, body: body, identifierPrefix: "repoaudt-analysis")
    }

    static func startQueueWatcher() {
        guard queueTimer == nil, Bundle.main.bundleIdentifier != nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 1.0, repeating: 1.5)
        timer.setEventHandler {
            let fm = FileManager.default
            guard fm.fileExists(atPath: queueFileURL.path) else { return }
            guard let data = try? Data(contentsOf: queueFileURL), !data.isEmpty else {
                try? fm.removeItem(at: queueFileURL)
                return
            }
            try? fm.removeItem(at: queueFileURL)
            guard let text = String(data: data, encoding: .utf8) else { return }
            for line in text.split(separator: "\n") {
                guard let lineData = line.data(using: .utf8),
                      let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
                      let title = obj["title"] as? String,
                      let body = obj["body"] as? String else { continue }
                sendNotification(title: title, body: body, identifierPrefix: "repoaudt-backend")
            }
        }
        timer.resume()
        queueTimer = timer
    }
}

@MainActor
final class BackendServerManager: ObservableObject {
    static let shared = BackendServerManager()

    private var serverProcess: Process?
    private var isStopping: Bool = false
    private var restartCount: Int = 0
    private let maxAutoRestarts: Int = 5
    @Published private(set) var port: Int = 18765
    @Published private(set) var isReady: Bool = false

    private init() {}

    func startIfNeeded() {
        isStopping = false
        if checkPortOpen(port: port) {
            isReady = true
            return
        }

        guard let resourcePath = Bundle.main.resourcePath else {
            return
        }
        let scriptPath = (resourcePath as NSString).appendingPathComponent("backend/server.py")
        guard FileManager.default.fileExists(atPath: scriptPath) else {
            return
        }

        let proc = Process()
        let pythonCandidates = [
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/usr/bin/python3"
        ]
        let chosenPython = pythonCandidates.first { FileManager.default.isExecutableFile(atPath: $0) } ?? "/usr/bin/python3"

        proc.executableURL = URL(fileURLWithPath: chosenPython)
        proc.arguments = ["-B", scriptPath]

        var env = ProcessInfo.processInfo.environment
        // Strip ephemeral sandbox/CLI localhost proxy env vars that may be dead after parent shell exits
        for proxyKey in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"] {
            if let val = env[proxyKey], val.contains("127.0.0.1") || val.contains("localhost") {
                env.removeValue(forKey: proxyKey)
            }
        }
        for caKey in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS", "AWS_CA_BUNDLE", "PIP_CERT", "npm_config_cafile", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH"] {
            if let val = env[caKey], val.contains("proxy_cert_") || !FileManager.default.fileExists(atPath: val) {
                env.removeValue(forKey: caKey)
            }
        }
        let extraPaths = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        if let existingPath = env["PATH"] {
            env["PATH"] = "\(extraPaths):\(existingPath)"
        } else {
            env["PATH"] = extraPaths
        }
        env["REPOAUDT_PORT"] = String(port)
        env["REPOCHEX_PORT"] = String(port)
        env["REPOCHECKER_PORT"] = String(port)
        env["PYTHONUNBUFFERED"] = "1"
        proc.environment = env

        proc.terminationHandler = { [weak self] terminatedProc in
            Task { @MainActor in
                guard let self = self else { return }
                if self.serverProcess === terminatedProc {
                    self.serverProcess = nil
                }
                guard !self.isStopping, self.restartCount < self.maxAutoRestarts else { return }
                self.restartCount += 1
                try? await Task.sleep(nanoseconds: 500_000_000)
                if !self.isStopping {
                    self.startIfNeeded()
                }
            }
        }

        do {
            try proc.run()
            self.serverProcess = proc
        } catch {
            NSLog("Failed to start RepoAUDT Mac backend server: \(error)")
        }

        Task {
            for _ in 0..<30 {
                if checkPortOpen(port: self.port) {
                    self.isReady = true
                    return
                }
                try? await Task.sleep(nanoseconds: 150_000_000)
            }
            self.isReady = true
        }
    }

    func stop() {
        isStopping = true
        if let proc = serverProcess, proc.isRunning {
            proc.terminate()
        }
        serverProcess = nil
    }

    private func checkPortOpen(port: Int) -> Bool {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { return false }
        defer { close(sock) }

        let result = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return result == 0
    }
}

@MainActor
final class WebViewCoordinator: NSObject, ObservableObject, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler {
    @Published var page: WorkspacePage = .dashboard
    @Published private(set) var repositories: [WorkspaceRepository] = []
    @Published private(set) var selectedRepositoryID: String?
    @Published private(set) var ready = false
    @Published private(set) var loadError: String?
    var language = "ja"
    private var pageLoaded = false

    func send(_ command: String, value: String = "", completion: (() -> Void)? = nil) {
        guard pageLoaded else {
            completion?()
            return
        }
        let script = """
        const previous = window.nativeWorkspaceQueue || Promise.resolve();
        const task = previous.catch(() => {}).then(() => nativeWorkspaceCommand(command, value));
        window.nativeWorkspaceQueue = task;
        await task;
        return null;
        """
        self.webView?.callAsyncJavaScript(script, arguments: ["command": command, "value": value],
                                    in: nil, in: .page) { [weak self] result in
            if case .failure(let error) = result {
                self?.loadError = (error as NSError).userInfo["WKJavaScriptExceptionMessage"] as? String ?? error.localizedDescription
                self?.ready = false
            }
            completion?()
        }
    }

    func reload() {
        loadError = nil
        ready = false
        pageLoaded = false
        webView?.reload()
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame,
              message.frameInfo.request.url?.host == "127.0.0.1" else { return }
        if message.name == "notify" {
            if let dict = message.body as? [String: Any] {
                let title = dict["title"] as? String ?? "RepoAUDT Mac"
                let body = dict["body"] as? String ?? (language == "en" ? "Repository analysis completed." : "リポジトリの解析が完了しました。")
                AppNotificationManager.sendAnalysisCompleted(title: title, body: body)
            }
            return
        }
        if message.name == "navigate" {
            if let dict = message.body as? [String: Any], let target = dict["page"] as? String {
                switch target {
                case "system": page = .system
                case "ai": page = .ai
                case "mcp": page = .mcp
                case "settings":
                    page = .audit
                    send("settings")
                default: break
                }
            }
            return
        }
        if message.name == "workspace",
           let dict = message.body as? [String: Any],
           ["export-pdf", "export-client-pdf"].contains(dict["action"] as? String ?? "") {
            let repoName = dict["repo"] as? String ?? ""
            let reportID = dict["report_id"] as? String ?? ""
            let isFinal = dict["final"] as? Bool ?? false
            NotificationCenter.default.post(
                name: .repoAudtExportPdf,
                object: nil,
                userInfo: [
                    "repo": repoName,
                    "client": (dict["action"] as? String) == "export-client-pdf",
                    "report_id": reportID,
                    "final": isFinal,
                ]
            )
            return
        }
        guard message.name == "workspace",
              let data = try? JSONSerialization.data(withJSONObject: message.body),
              let snapshot = try? JSONDecoder().decode(WorkspaceSnapshot.self, from: data) else { return }
        // Keep a single sidebar row for each saved repository.
        var seen = Set<String>()
        repositories = snapshot.repositories.filter { seen.insert($0.id).inserted }
        if let sid = snapshot.selectedID, !sid.isEmpty {
            selectedRepositoryID = sid
        }
        if ![WorkspacePage.dashboard, .news, .ai, .mcp, .system].contains(page), let mode = snapshot.page {
            switch mode {
            case "arch": page = .architecture
            case "seq": page = .sequence
            case "coderabbit": page = .audit
            case "chat": page = .chat
            default: break
            }
        }
        ready = true
        loadError = nil
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        pageLoaded = true
        send("language", value: language)
        send("page", value: page.command)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        ready = false
        loadError = error.localizedDescription
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        ready = false
        loadError = error.localizedDescription
    }

    weak var webView: WKWebView?

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.allow)
            return
        }

        if let host = url.host, host != "127.0.0.1" && host != "localhost" {
            NSWorkspace.shared.open(url)
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    func webView(
        _ webView: WKWebView,
        createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        if let url = navigationAction.request.url {
            NSWorkspace.shared.open(url)
        }
        return nil
    }

    func webView(
        _ webView: WKWebView,
        runJavaScriptAlertPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping () -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = "RepoAUDT Mac"
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        alert.runModal()
        completionHandler()
    }

    func webView(
        _ webView: WKWebView,
        runJavaScriptConfirmPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping (Bool) -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = "RepoAUDT Mac"
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "キャンセル")
        let response = alert.runModal()
        completionHandler(response == .alertFirstButtonReturn)
    }
}

struct PortalWebView: NSViewRepresentable {
    let url: URL
    let coordinator: WebViewCoordinator
    var pageZoom: Double = UIFontScale.defaultScale

    func makeNSView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.preferences.setValue(true, forKey: "developerExtrasEnabled")
        config.userContentController.add(coordinator, name: "workspace")
        config.userContentController.add(coordinator, name: "notify")
        config.userContentController.add(coordinator, name: "navigate")
        config.userContentController.addUserScript(WKUserScript(
            source: "document.documentElement.classList.add('native-host')",
            injectionTime: .atDocumentStart, forMainFrameOnly: true))

        let wv = WKWebView(frame: .zero, configuration: config)
        wv.navigationDelegate = coordinator
        wv.uiDelegate = coordinator
        wv.setValue(false, forKey: "drawsBackground")
        wv.pageZoom = CGFloat(UIFontScale.clamp(pageZoom))
        coordinator.webView = wv
        wv.load(URLRequest(url: url))
        return wv
    }

    func updateNSView(_ nsView: WKWebView, context: Context) {
        let targetZoom = CGFloat(UIFontScale.clamp(pageZoom))
        if abs(nsView.pageZoom - targetZoom) > 0.001 {
            nsView.pageZoom = targetZoom
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    let coordinator = WebViewCoordinator()

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        if Bundle.main.bundleIdentifier != nil {
            UNUserNotificationCenter.current().delegate = self
            AppNotificationManager.requestAuthorization()
            AppNotificationManager.startQueueWatcher()
        }
        if let iconPath = Bundle.main.path(forResource: "AppIcon", ofType: "icns"),
           let iconImg = NSImage(contentsOfFile: iconPath) {
            NSApp.applicationIconImage = iconImg
        }
        BackendServerManager.shared.startIfNeeded()
        NSApp.activate(ignoringOtherApps: true)
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }

    func applicationWillTerminate(_ notification: Notification) {
        BackendServerManager.shared.stop()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }
}

@main
enum RepoAUDTEntry {
    @MainActor static func main() {
        guard CommandLine.arguments.dropFirst().first == "--notify-only" else {
            RepoAUDTMacApp.main()
            return
        }
        // No window, dashboard server or monitor in the notification process.
        let data = FileHandle.standardInput.readDataToEndOfFile()
        guard let message = try? JSONDecoder().decode([String: String].self, from: data),
              let title = message["title"], let body = message["body"] else { exit(2) }
        NSApplication.shared.setActivationPolicy(.prohibited)
        AppNotificationManager.sendNotification(title: title, body: body) { ok, _ in
            exit(ok ? 0 : 1)
        }
        RunLoop.main.run(until: Date().addingTimeInterval(10))
        exit(1)
    }
}

struct RepoAUDTMacApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @AppStorage(UIFontScale.storageKey) private var uiFontScale: Double = UIFontScale.defaultScale

    var body: some Scene {
        WindowGroup("RepoAUDT Mac") {
            MainContentView(coordinator: appDelegate.coordinator)
                .applyAppFontScale(uiFontScale)
                .frame(minWidth: 900, minHeight: 620)
        }
        .windowToolbarStyle(.unifiedCompact)
        .defaultSize(width: 1180, height: 800)
        .commands {
            TextEditingCommands()
            CommandGroup(replacing: .newItem) {
                let isEn = appDelegate.coordinator.language == "en"
                Button(isEn ? "Analyze GitHub URL / Manage Repositories..." : "GitHub URLを追加分析 / リスト管理...") {
                    appDelegate.coordinator.page = .audit
                    appDelegate.coordinator.send("analyze")
                }
                .keyboardShortcut("n", modifiers: [.command])

                Button(isEn ? "AI API Keys & Security Audit Settings..." : "AI APIキー & 脆弱性監査設定 (管理画面)...") {
                    appDelegate.coordinator.page = .audit
                    appDelegate.coordinator.send("settings")
                }
                .keyboardShortcut(",", modifiers: [.command])

                Button(isEn ? "Show Action-Required Alerts" : "要対応アラート一覧を表示") {
                    appDelegate.coordinator.page = .audit
                    appDelegate.coordinator.webView?.evaluateJavaScript("openActionRequiredHubModal()", completionHandler: nil)
                }
                .keyboardShortcut("e", modifiers: [.command, .shift])

                Button(isEn ? "Open Health Monitor" : "死活監視モニターを開く") {
                    appDelegate.coordinator.page = .audit
                    appDelegate.coordinator.webView?.evaluateJavaScript("openHealthModal()", completionHandler: nil)
                }
                .keyboardShortcut("h", modifiers: [.command, .shift])
            }
            CommandGroup(after: .toolbar) {
                let isEn = appDelegate.coordinator.language == "en"
                Divider()
                Button(isEn ? "Increase Text Size" : "文字を大きく") {
                    UIFontScale.zoomIn()
                }
                .keyboardShortcut("+", modifiers: [.command])
                .disabled(UIFontScale.clamp(uiFontScale) >= UIFontScale.maxScale)

                Button(isEn ? "Decrease Text Size" : "文字を小さく") {
                    UIFontScale.zoomOut()
                }
                .keyboardShortcut("-", modifiers: [.command])
                .disabled(UIFontScale.clamp(uiFontScale) <= UIFontScale.minScale)

                Button(isEn ? "Reset Text Size" : "標準サイズに戻す") {
                    UIFontScale.reset()
                }
                .keyboardShortcut("0", modifiers: [.command])
                .disabled(UIFontScale.isSelected(uiFontScale, preset: UIFontScale.defaultScale))
            }
        }
    }
}
