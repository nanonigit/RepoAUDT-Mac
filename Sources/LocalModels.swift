import Foundation
import SwiftUI

private final class NoModelRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}

@MainActor
final class LocalModels: ObservableObject {
    struct Installed: Decodable, Identifiable {
        let name: String
        let size: Int64
        var id: String { name }
    }
    struct Listing: Decodable { let models: [Installed] }
    struct Event: Decodable {
        let status, error: String?
        let total, completed: Int64?
    }
    @Published var installed: [Installed] = []
    @Published var online = false
    @Published var progress = ""
    @Published var failure = ""
    private var process: Process?
    private var operation: Task<Void, Never>?
    private let session = URLSession(configuration: .ephemeral, delegate: NoModelRedirect(), delegateQueue: nil)
    private let base: URL
    init(base: URL = URL(string: "http://127.0.0.1:11434/api/")!) { self.base = base }
    var binary: String? {
        ["/opt/homebrew/bin/ollama","/usr/local/bin/ollama","/Applications/Ollama.app/Contents/Resources/ollama"]
            .first { FileManager.default.isExecutableFile(atPath: $0) }
    }
    @Published var hardware = ModelFit.current()
    @Published var notice = ""
    @Published var upgrading = false
    var recommended: String? { hardware.recommended(installed: installed.map(\.name)) }
    var brew: String? {
        guard let binary else { return nil }
        let real = URL(fileURLWithPath:binary).resolvingSymlinksInPath().path
        return ["/opt/homebrew", "/usr/local"].first {
            real.hasPrefix($0 + "/Cellar/ollama/") && FileManager.default.isExecutableFile(atPath:$0+"/bin/brew")
        }.map { $0 + "/bin/brew" }
    }
    func upgrade(english: Bool) async throws {
        guard let brew else { throw URLError(.fileDoesNotExist) }
        upgrading = true
        defer { upgrading = false }
        let result = try await Task.detached {
            let task = Process()
            task.executableURL = URL(fileURLWithPath:brew)
            task.arguments = ["upgrade","ollama"]
            task.environment = ProcessInfo.processInfo.environment.merging(["HOMEBREW_NO_INSTALL_CLEANUP":"1","NONINTERACTIVE":"1"]) { _,new in new }
            task.standardInput = FileHandle.nullDevice
            task.standardOutput = FileHandle.nullDevice
            task.standardError = FileHandle.nullDevice
            try task.run()
            task.waitUntilExit()
            return task.terminationStatus
        }.value
        notice = result == 0
            ? (english ? "Upgrade check complete. Restart Ollama to apply updates." : "更新確認が完了しました。更新の反映にはOllamaを再起動してください。")
            : (english ? "Homebrew upgrade failed." : "Homebrewでの更新に失敗しました。")
    }
    func run(_ label: String, _ work: @escaping () async throws -> Void) {
        guard progress.isEmpty else { return }
        failure = ""
        notice = ""
        progress = label
        operation = Task {
            defer { progress = ""; operation = nil }
            do { try await work() }
            catch { if !Task.isCancelled { failure = error.localizedDescription } }
        }
    }
    func cancel() { operation?.cancel() }

    func refresh() async throws {
        hardware = .current()
        do {
            let request = URLRequest(url: base.appendingPathComponent("tags"), cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 4)
            let (data,response) = try await session.data(for: request)
            try check(response)
            installed = try JSONDecoder().decode(Listing.self, from: data).models
            online = true
            failure = ""
        } catch {
            online = false
            installed = []
            throw error
        }
    }
    func start() async throws {
        guard let binary else { throw URLError(.fileDoesNotExist) }
        if process?.isRunning != true {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: binary)
            p.arguments = ["serve"]
            p.environment = ProcessInfo.processInfo.environment.merging(["OLLAMA_HOST":"127.0.0.1:11434"]) { _,new in new }
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            try p.run()
            process = p
        }
        for _ in 0..<12 {
            try await Task.sleep(for: .milliseconds(500))
            if (try? await refresh()) != nil { return }
        }
        throw URLError(.cannotConnectToHost)
    }
    private func check(_ response: URLResponse) throws {
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else { throw URLError(.badServerResponse) }
    }
    func change(_ name: String, delete: Bool) async throws {
        let available = installed.contains { $0.name == name }
        if !delete {
            hardware = .current()
            if let option = ModelFit.options.first(where: { $0.id == name }), !hardware.space(option) {
                throw CocoaError(.fileWriteOutOfSpace)
            }
        }
        guard available || (!delete && ModelFit.options.contains(where: { $0.id == name }))
        else { throw URLError(.badURL) }
        var request = URLRequest(url: base.appendingPathComponent(delete ? "delete" : "pull"), timeoutInterval: 180)
        request.httpMethod = delete ? "DELETE" : "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: ["model": name])
        let (bytes,response) = try await session.bytes(for: request)
        try check(response)
        var success = delete
        for try await line in bytes.lines {
            try Task.checkCancellation()
            let event = try JSONDecoder().decode(Event.self, from: Data(line.utf8))
            if let error = event.error { throw NSError(domain: "Ollama",code: 1,userInfo:[NSLocalizedDescriptionKey:String(error.prefix(200))]) }
            if event.status == "success" { success = true }
            if let n = event.completed, let total = event.total, total > 0 {
                progress = name + " · " + (Double(n)/Double(total)).formatted(.percent.precision(.fractionLength(0)))
            } else { progress = name + " · " + (event.status ?? "…") }
        }
        guard success else { throw URLError(.networkConnectionLost) }
        try await refresh()
        guard installed.contains(where: { $0.name == name }) != delete else { throw URLError(.cannotParseResponse) }
    }
}

struct ModelControls: View {
    @ObservedObject var models: LocalModels
    @ObservedObject var store: ConnectionStore
    let secondary: Bool
    let english: Bool
    @State private var deleting: String?
    @State private var choice = ""
    @State private var updating: String?
    @State private var upgradeRuntime = false
    private func t(_ ja: String,_ en: String) -> String { english ? en : ja }
    private var selected: String { secondary ? store.secondaryModel : store.model }
    private var compatible: Bool {
        ["http://localhost:11434/v1","http://127.0.0.1:11434/v1"].contains(store.localURL.trimmingCharacters(in: CharacterSet(charactersIn:"/")))
    }
    private func used(_ name: String) -> Bool {
        let primary = store.provider == "local" ? store.model : store.savedModel(for: "local")
        return [primary,store.secondaryProvider == "local" ? store.secondaryModel : ""].contains { $0 == name || $0 + ":latest" == name }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Ollama").bold()
                Text(models.online ? t("接続済み","Connected") : t("未接続","Offline")).foregroundStyle(.secondary)
                Spacer()
                Button(t("再読込","Reload")) { models.run("…") { try await models.refresh() } }
                if !models.online {
                    if models.binary != nil {
                        Button(t("Ollamaを起動","Start Ollama")) { models.run("Ollama…") { try await models.start() } }
                    } else {
                        Link(t("Ollamaを入手","Get Ollama"),destination: URL(string:"https://ollama.com/download/mac")!)
                    }
                }
            }
            if !compatible {
                Text(t("Ollamaの選択には API ベース URL を http://127.0.0.1:11434/v1 に設定して保存してください。","Set and save http://127.0.0.1:11434/v1 to select Ollama models."))
            }
            hardwareSummary
            if models.online { installedRows }
            catalog
            if models.brew != nil {
                Button(t("Ollama本体を更新…","Upgrade Ollama…")) { upgradeRuntime = true }
                    .alert(t("HomebrewでOllamaを更新しますか？","Upgrade Ollama with Homebrew?"), isPresented:$upgradeRuntime) {
                        Button(t("更新","Upgrade")) { models.run("Homebrew…") { try await models.upgrade(english:english) } }
                        Button(t("キャンセル","Cancel"),role:.cancel) {}
                    } message: {
                        Text(t("このMacの共有ランタイムと必要な依存関係が更新されます。","Updates the shared runtime and required dependencies on this Mac."))
                    }
            } else if models.binary != nil {
                Link(t("Ollama本体の最新版","Latest Ollama release"),destination:URL(string:"https://ollama.com/download/mac")!)
            }
        }
        .disabled(!models.progress.isEmpty || store.busy)
        .task {
            if !models.online && models.progress.isEmpty { try? await models.refresh() }
            if choice.isEmpty { choice = models.recommended ?? ModelFit.options[0].id }
        }
        .alert(t("共有モデルを削除しますか？","Delete shared model?"), isPresented: Binding(
            get:{ deleting != nil },set:{ if !$0 { deleting = nil } }), presenting: deleting) { name in
            Button(t("削除","Delete"), role: .destructive) {
                guard !used(name) else { return }
                models.run(name) { try await models.change(name,delete:true) }
            }
            Button(t("キャンセル","Cancel"),role:.cancel) {}
        } message: { name in
            Text(name + t(" は他のアプリからも利用できなくなります。"," will also be unavailable to other apps."))
        }
        .alert(t("共有モデルを更新しますか？","Update shared model?"),isPresented:Binding(
            get:{ updating != nil },set:{ if !$0 { updating = nil } }),presenting:updating) { name in
            Button(t("更新","Update")) { models.run(name) {
                try await models.change(name,delete:false)
                models.notice = name + t(" の更新確認が完了しました。"," update check complete.")
            } }
            Button(t("キャンセル","Cancel"),role:.cancel) {}
        } message: { name in Text(verbatim:name) }
        if !models.progress.isEmpty {
            HStack {
                ProgressView().controlSize(.small)
                Text(verbatim: models.progress)
                if !models.upgrading { Button(t("中止","Cancel")) { models.cancel() } }
            }
        }
        if !models.notice.isEmpty { Text(models.notice) }
        if !models.failure.isEmpty { Text(verbatim: models.failure).foregroundStyle(.orange) }
    }

    private var hardwareSummary: some View {
        let h = models.hardware
        let disk = h.disk.map { String(Int($0)) + " GB" } ?? "?"
        return Text((h.silicon ? "Apple Silicon" : "Intel") + " · CPU \(h.cores) · RAM \(h.ram) GB · " + t("空き約 ","Free ~") + disk)
            .uiFont(.caption).foregroundStyle(.secondary)
    }
    private var catalog: some View {
        VStack(alignment:.leading,spacing:6) {
            Picker(t("モデル候補","Available models"), selection:$choice) {
                ForEach(ModelFit.options) { o in
                    Text(o.id + " · " + String(o.gb) + " GB" + badge(o)).tag(o.id)
                }
            }
            if let option = ModelFit.options.first(where: { $0.id == choice }) {
                let present = models.installed.contains { $0.name == choice }
                Text(t("目安 RAM ","Suggested RAM ") + String(option.ram) + " GB · CPU " + String(option.cores) + t("コア以上。空き5 GBを確保。"," cores or more. Reserves 5 GB."))
                    .uiFont(.caption).foregroundStyle(.secondary)
                if !present {
                    Button(t("ダウンロード","Download")) {
                        let name = choice
                        models.run(name) { try await models.change(name,delete:false) }
                    }.disabled(!models.online || !models.hardware.space(option))
                }
            }
        }
    }
    private func badge(_ option: ModelFit.Option) -> String {
        if option.id == models.recommended { return t("（おすすめ）"," (recommended)") }
        if !models.hardware.fits(option) { return t("（高負荷）"," (heavy)") }
        if models.installed.contains(where:{ $0.name == option.id }) { return t("（導入済み）"," (installed)") }
        if !models.hardware.space(option) { return t("（空き不足・不明）"," (insufficient or unknown space)") }
        return t("（利用目安内）"," (likely fit)")
    }

    private var installedRows: some View {
        ForEach(models.installed) { item in
            HStack {
                Text(verbatim: item.name).textSelection(.enabled)
                Text(ByteCountFormatter.string(fromByteCount:item.size,countStyle:.file)).foregroundStyle(.secondary)
                Spacer()
                Button(selected == item.name ? t("選択中","Selected") : t("選択","Select")) {
                    if secondary { store.secondaryModel = item.name } else { store.model = item.name }
                }.disabled(!compatible || selected == item.name)
                Button(t("更新…","Update…")) { updating = item.name }
                Button(role:.destructive) { deleting = item.name } label: {
                    Label(t("削除","Delete"), systemImage:"trash")
                }.disabled(used(item.name))
                .help(used(item.name) ? t("先に使用モデルを変更してください","Switch models first") : t("モデルを削除","Delete model"))
            }
        }
    }
}
