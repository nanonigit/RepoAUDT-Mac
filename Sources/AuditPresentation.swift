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
        let cutoff = start(comparison, now: now)
        return ordered.last { $0.0 <= cutoff }?.1
    }

    private static func start(_ comparison: Int, now: Date) -> Date {
        if comparison == 1 { return now.addingTimeInterval(-86400) }
        return Calendar.current.date(byAdding: comparison == 30 ? .month : .day,
                                     value: comparison == 30 ? -1 : -comparison, to: now) ?? now
    }

    static func trend(_ samples: [(Date, Int)], comparison: Int, now: Date, live: Int) -> [(Date, Int)] {
        let ordered = samples.filter { $0.0 < now }.sorted { $0.0 < $1.0 }
        if comparison == 0 { return Array(ordered.suffix(24)) + [(now, live)] }
        let cutoff = start(comparison, now: now)
        var points = ordered.filter { $0.0 > cutoff }
        // Carry the same baseline as the delta label, only when it exists.
        if let base = ordered.last(where: { $0.0 <= cutoff }) {
            points.insert((cutoff, base.1), at: 0)
        }
        points.append((now, live))
        guard points.count > 98 else { return points }

        // Preserve both extremes in each time slice and retain exact endpoints.
        let width = now.timeIntervalSince(cutoff) / 48
        guard width > 0 else { return points }
        let groups = Dictionary(grouping: 1..<(points.count - 1)) { index in
            min(47, Int(points[index].0.timeIntervalSince(cutoff) / width))
        }
        var result = [points[0]]
        for key in groups.keys.sorted() {
            guard let indices = groups[key],
                  let low = indices.min(by: { points[$0].1 < points[$1].1 }),
                  let high = indices.max(by: { points[$0].1 < points[$1].1 }) else { continue }
            result.append(points[min(low, high)])
            if low != high { result.append(points[max(low, high)]) }
        }
        result.append((now, live))
        return result
    }

    static func visible(_ order: [String], hidden: String) -> [String] {
        let excluded = Set(hidden.split(separator: ",").map(String.init))
        return order.filter { !excluded.contains($0) }
    }
}
