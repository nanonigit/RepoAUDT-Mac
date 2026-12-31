import Foundation

struct ModelFit {
    struct Option: Identifiable {
        let id: String
        let gb: Double
        let ram: Int
        let cores: Int
    }
    static let options = [
        Option(id:"qwen3:0.6b",gb:0.523,ram:4,cores:2),
        Option(id:"qwen3:1.7b",gb:1.4,ram:8,cores:4),
        Option(id:"qwen3:4b",gb:2.5,ram:12,cores:4),
        Option(id:"gemma3:4b",gb:3.4,ram:16,cores:6),
        Option(id:"qwen3:8b",gb:5.2,ram:16,cores:8),
        Option(id:"qwen3:14b",gb:9.3,ram:24,cores:8),
        Option(id:"qwen3:30b",gb:19,ram:48,cores:10)
    ]
    let silicon: Bool
    let cores: Int
    let ram: Int
    let disk: Double?

    static func current() -> Self {
        let info = ProcessInfo.processInfo
        var supported: Int32 = 0
        var size = MemoryLayout<Int32>.size
        sysctlbyname("hw.optional.arm64", &supported, &size, nil, 0)
        let home = FileManager.default.homeDirectoryForCurrentUser
        let folder = info.environment["OLLAMA_MODELS"].map { URL(fileURLWithPath:$0) }
            ?? home.appendingPathComponent(".ollama/models")
        let volume = FileManager.default.fileExists(atPath:folder.path) ? folder : home
        let free = try? volume.resourceValues(forKeys:[.volumeAvailableCapacityKey]).volumeAvailableCapacity
        return Self(silicon:supported == 1, cores:info.activeProcessorCount,
                    ram:Int(info.physicalMemory >> 30), disk:free.map { Double($0)/1e9 })
    }
    func fits(_ o: Option) -> Bool {
        ram >= o.ram && cores >= o.cores && (silicon || o.ram <= 12)
    }
    func space(_ o: Option) -> Bool { (disk ?? 0) >= o.gb + 5 }
    func recommended(installed: [String]) -> String? {
        let possible = Self.options.filter { fits($0) && (installed.contains($0.id) || space($0)) }
        let balanced = possible.filter { $0.ram < ram && $0.id.hasPrefix("qwen3:") }
        return balanced.last?.id ?? possible.first?.id
    }
}
