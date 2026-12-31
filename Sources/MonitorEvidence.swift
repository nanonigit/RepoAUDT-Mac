import Foundation

enum MonitorEvidence {
    static func isStale(saved: String, head: String) -> Bool {
        guard !head.isEmpty else { return false }
        guard min(saved.count, head.count) >= 7 else { return true }
        return !head.lowercased().hasPrefix(saved.lowercased()) && !saved.lowercased().hasPrefix(head.lowercased())
    }

    static func failure(_ row: [String: Any], english: Bool) -> String {
        let reason: String
        switch row["error_code"] as? String {
        case "timeout": reason = english ? "Timed out" : "タイムアウト"
        case "launch": reason = english ? "Could not start Git" : "Git 起動失敗"
        case "access": reason = english ? "Check access and URL" : "権限・URLを確認"
        case "network": reason = english ? "Network error" : "通信エラー"
        case "disk": reason = english ? "Disk full" : "空き容量不足"
        case "revision": reason = english ? "Revision unavailable" : "対象コミット取得不可"
        case "failed": reason = english ? "Git failed" : "Git 処理失敗"
        default: return english ? "Cause not recorded" : "原因の記録なし"
        }
        var parts = [reason]
        if let step = row["error_step"] as? String { parts.insert("git " + step, at: 0) }
        if let limit = row["timeout_seconds"] as? Int {
            parts.append(english ? "limit \(limit)s" : "上限\(limit)秒")
        }
        if let elapsed = row["elapsed_seconds"] as? Int {
            parts.append(english ? "\(elapsed)s elapsed" : "経過\(elapsed)秒")
        }
        return parts.joined(separator: " · ")
    }
}

protocol MonitorRecord {
    var repo: String { get }
    var phase: String { get }
    var revision: String { get }
    var committedAt: String { get }
    var detectedAt: String { get }
    var completedAt: String { get }
    var failedAt: String { get }
}

enum MonitorScope: String {
    case all, commits, audits

    func rows<T: MonitorRecord>(_ input: [T]) -> [T] {
        switch self {
        case .all: return input
        case .commits:
            var seen = Set<String>()
            return input.filter {
                !$0.revision.isEmpty && seen.insert($0.repo.lowercased() + "@" + $0.revision).inserted
            }.sorted { date($0.committedAt) > date($1.committedAt) }
        case .audits:
            return input.filter { !["history", "detected"].contains($0.phase) }
        }
    }

    private func date(_ value: String) -> Date {
        (try? Date(value, strategy: .iso8601)) ?? .distantPast
    }
}
