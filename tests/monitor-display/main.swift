import Foundation

struct Row: MonitorRecord {
    let repo, phase, revision, committedAt: String
    let detectedAt = ""
    let completedAt = ""
    let failedAt = ""
}

let events = [
    Row(repo: "a", phase: "failed", revision: "bbb", committedAt: "2026-12-30T01:00:00Z"),
    Row(repo: "a", phase: "history", revision: "aaa", committedAt: "2026-12-29T02:00:00Z"),
    Row(repo: "a", phase: "failed", revision: "bbb", committedAt: "2026-12-30T01:00:00Z"),
    Row(repo: "b", phase: "completed", revision: "bbb", committedAt: "2026-12-30T03:00:00Z")
]
let commits = MonitorScope.commits.rows(events)
let audits = MonitorScope.audits.rows(events)
precondition(MonitorScope.all.rows(events).count == 4)
precondition(commits.map { $0.repo + $0.revision } == ["bbbb", "abbb", "aaaa"])
precondition(audits.map(\.phase) == ["failed", "failed", "completed"])
print("commits", commits.count, "attempts", audits.count)
let head = String(repeating: "b", count: 40)
print("mismatch", MonitorEvidence.isStale(saved: "aaaaaaa", head: head))
print("cleared", !MonitorEvidence.isStale(saved: head, head: head))
precondition(!MonitorEvidence.isStale(saved: "bbbbbbb", head: head))
let failure = MonitorEvidence.failure(["error_code": "timeout", "error_step": "fetch", "timeout_seconds": 900], english: false)
precondition(failure.contains("900秒") && failure.contains("git fetch"))
print(failure)
