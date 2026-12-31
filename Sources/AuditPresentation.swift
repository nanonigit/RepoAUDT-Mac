import Foundation

enum AuditPresentation {
    static func state(_ sha: String, _ head: String, _ phase: String?, _ failed: Bool, _ incomplete: Bool) -> String {
        if phase == "running" { return "running" }
        if failed || (phase == "failed" && head != sha) { return "failed" }
        guard head.count >= 40, sha == head else { return "pending" }
        return incomplete ? "partial" : "fresh"
    }

    static func baseline(_ samples: [(Date, [Int])], comparison: Int, now: Date) -> [Int]? {
        let ordered = samples.filter { $0.0 <= now && $0.1.count == 4 }.sorted { $0.0 < $1.0 }
        if comparison == 0 { return ordered.dropLast().last?.1 }
        let cutoff = Calendar.current.date(byAdding: comparison == 30 ? .month : .day,
                                          value: comparison == 30 ? -1 : -comparison, to: now) ?? now
        return ordered.last { $0.0 <= cutoff }?.1
    }

    static func visible(_ order: [String], hidden: String) -> [String] {
        let excluded = Set(hidden.split(separator: ",").map(String.init))
        return order.filter { !excluded.contains($0) }
    }
}
