import AppKit
import SwiftUI

// MARK: - Orchestration Models

struct OrchestratorVerifierResult: Decodable {
    let mode: String
    let consensus: String
    let consensusLabel: String
    let summary: String
    let action: String
    let checkedAt: String

    enum CodingKeys: String, CodingKey {
        case mode, consensus, summary, action
        case consensusLabel = "consensus_label"
        case checkedAt = "checked_at"
    }
}

struct OrchestratorDraft: Decodable {
    let branchName: String
    let prTitle: String
    let prBody: String
    let checklist: [String]
    let generatedAt: String

    enum CodingKeys: String, CodingKey {
        case checklist
        case branchName = "branch_name"
        case prTitle = "pr_title"
        case prBody = "pr_body"
        case generatedAt = "generated_at"
    }
}

struct OrchestratorEvent: Decodable, Identifiable {
    let at: String
    let actor: String
    let action: String
    let detail: String
    var id: String { "\(at)-\(actor)-\(action)-\(detail)" }
}

struct OrchestratorTask: Decodable, Identifiable {
    let id: String
    let fingerprint: String
    let diagramId: String
    let repo: String
    let priorityTier: String
    let severity: String
    let title: String
    let file: String
    let reason: String
    let owaspId: String
    let owaspLabelJa: String
    let owaspLabelEn: String
    let owaspVersion: String
    let detectedCommit: String
    let stage: String
    let verifierResult: OrchestratorVerifierResult?
    let remediationDraft: OrchestratorDraft?
    let approvedAt: String?
    let issueUrl: String?
    let closedAt: String?
    let closedCommit: String?
    let incompleteScanNote: String
    let history: [OrchestratorEvent]

    enum CodingKeys: String, CodingKey {
        case id, fingerprint, repo, severity, title, file, reason, stage, history
        case diagramId = "diagram_id"
        case priorityTier = "priority_tier"
        case owaspId = "owasp_id"
        case owaspLabelJa = "owasp_label_ja"
        case owaspLabelEn = "owasp_label_en"
        case owaspVersion = "owasp_version"
        case detectedCommit = "detected_commit"
        case verifierResult = "verifier_result"
        case remediationDraft = "remediation_draft"
        case approvedAt = "approved_at"
        case issueUrl = "issue_url"
        case closedAt = "closed_at"
        case closedCommit = "closed_commit"
        case incompleteScanNote = "incomplete_scan_note"
    }
}

struct OrchestratorSummary: Decodable {
    let triage: Int
    let verifying: Int
    let awaitingApproval: Int
    let inProgress: Int
    let verifiedClosed: Int
    let falsePositive: Int
    let total: Int

    enum CodingKeys: String, CodingKey {
        case triage, verifying, total
        case awaitingApproval = "awaiting_approval"
        case inProgress = "in_progress"
        case verifiedClosed = "verified_closed"
        case falsePositive = "false_positive"
    }
}

struct OrchestratorVerifierStatus: Decodable {
    let running: Bool
    let total: Int
    let completed: Int
    let currentTaskId: String
    let lastFinishedAt: String
    let lastError: String

    enum CodingKeys: String, CodingKey {
        case running, total, completed
        case currentTaskId = "current_task_id"
        case lastFinishedAt = "last_finished_at"
        case lastError = "last_error"
    }
}

struct OrchestratorBoardResponse: Decodable {
    let ok: Bool
    let tasks: [OrchestratorTask]
    let summary: OrchestratorSummary
    let verifier: OrchestratorVerifierStatus
    let issueError: String?

    enum CodingKeys: String, CodingKey {
        case ok, tasks, summary, verifier
        case issueError = "issue_error"
    }
}

// MARK: - Task Board & Orchestration View

struct TaskOrchestratorView: View {
    let port: Int
    let english: Bool
    let onOpenRepo: (_ diagramId: String) -> Void

    @State private var tasks: [OrchestratorTask] = []
    @State private var summary = OrchestratorSummary(
        triage: 0, verifying: 0, awaitingApproval: 0, inProgress: 0, verifiedClosed: 0, falsePositive: 0, total: 0
    )
    @State private var verifier = OrchestratorVerifierStatus(
        running: false, total: 0, completed: 0, currentTaskId: "", lastFinishedAt: "", lastError: ""
    )
    @State private var selectedStage: String = "ALL"
    @State private var selectedRepo: String = "__ALL__"
    @State private var searchText: String = ""
    @State private var loading: Bool = false
    @State private var busyTaskId: String? = nil
    @State private var expandedDraftIds: Set<String> = []
    @State private var expandedHistoryIds: Set<String> = []
    @State private var toastMessage: String = ""
    @State private var pollTask: Task<Void, Never>? = nil

    private func t(_ ja: String, _ en: String) -> String { english ? en : ja }

    private var repoOptions: [String] {
        Array(Set(tasks.map(\.repo))).filter { !$0.isEmpty }.sorted()
    }

    private var filteredTasks: [OrchestratorTask] {
        tasks.filter { item in
            if selectedStage != "ALL" && item.stage != selectedStage { return false }
            if selectedRepo != "__ALL__" && item.repo != selectedRepo { return false }
            if !searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let q = searchText.lowercased()
                let hay = "\(item.repo) \(item.title) \(item.file) \(item.owaspId)".lowercased()
                if !hay.contains(q) { return false }
            }
            return true
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                headerBar
                if verifier.running {
                    verifierProgressBanner
                }
                if !toastMessage.isEmpty {
                    toastBanner
                }
                stageStrip
                filterRow
                if loading && tasks.isEmpty {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text(t("タスクを読み込み中…", "Loading audit tasks…"))
                            .uiFont(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, minHeight: 140)
                } else if filteredTasks.isEmpty {
                    emptyStateCard
                } else {
                    LazyVStack(alignment: .leading, spacing: 10) {
                        ForEach(filteredTasks) { task in
                            taskCard(task)
                        }
                    }
                }
            }
            .padding(20)
            .frame(maxWidth: 1240, alignment: .leading)
        }
        .task {
            await loadTasks()
        }
        .onDisappear {
            pollTask?.cancel()
            pollTask = nil
        }
    }

    // MARK: - Header & Controls

    private var headerBar: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Image(systemName: "checklist")
                        .uiFont(.title3)
                        .foregroundStyle(SemanticColors.role("actionText"))
                    Text(t("監査タスク管理・エージェント連携", "Audit Task Board & Orchestration"))
                        .uiFont(.title2.bold())
                }
                Text(t(
                    "P0/P1 指摘を「AI クロスチェック検証 → PR ドラフト生成 → 人間承認ゲート → コミット再スキャン自動クローズ」まで一貫管理します。",
                    "Orchestrate P0/P1 findings from AI cross-check verification and PR draft generation through human approval to re-scan auto-close."
                ))
                .uiFont(.caption)
                .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            HStack(spacing: 8) {
                Button {
                    Task { await triggerBatchVerify(taskIds: nil) }
                } label: {
                    Label(
                        t("P0/P1 を一括 AI 検証 (\(min(summary.triage, 10)))", "AI Verify Batch (\(min(summary.triage, 10)))"),
                        systemImage: "sparkles"
                    )
                    .uiFont(.caption.weight(.semibold))
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(verifier.running || summary.triage == 0)

                Button {
                    Task { await loadTasks() }
                } label: {
                    Label(t("最新スキャンと同期", "Sync Scans"), systemImage: "arrow.clockwise")
                        .uiFont(.caption)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(loading)
            }
        }
    }

    private var verifierProgressBanner: some View {
        HStack(spacing: 10) {
            ProgressView().controlSize(.small)
            Text(t(
                "Verifier エージェント実行中: \(verifier.completed) / \(max(1, verifier.total)) 件完了（AI クロスチェック＋修正ドラフト生成）",
                "Verifier Agent running: \(verifier.completed) / \(max(1, verifier.total)) completed (AI cross-check & draft generation)"
            ))
            .uiFont(.caption.weight(.medium).monospacedDigit())
            .foregroundStyle(SemanticColors.role("infoText"))
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(SemanticColors.role("infoText").opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(SemanticColors.role("infoText").opacity(0.35), lineWidth: 1))
    }

    private var toastBanner: some View {
        HStack(spacing: 8) {
            Image(systemName: "checkmark.circle.fill")
                .uiFont(.caption)
                .foregroundStyle(SemanticColors.role("successText"))
            Text(toastMessage)
                .uiFont(.caption)
            Spacer()
            Button {
                toastMessage = ""
            } label: {
                Image(systemName: "xmark")
                    .uiFont(.caption2)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(SemanticColors.role("successText").opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
    }

    private var stageStrip: some View {
        let items: [(id: String, ja: String, en: String, count: Int, color: Color)] = [
            ("ALL", "すべて", "All", summary.total, .secondary),
            ("triage", "未検証", "Triage", summary.triage, .orange),
            ("verifying", "AI 検証中", "Verifying", summary.verifying, SemanticColors.role("infoText")),
            ("awaiting_approval", "人間承認待ち", "Approval", summary.awaitingApproval, Color(red: 0.92, green: 0.24, blue: 0.28)),
            ("in_progress", "修正中", "In Progress", summary.inProgress, SemanticColors.role("actionText")),
            ("verified_closed", "再スキャン済", "Verified Closed", summary.verifiedClosed, SemanticColors.role("successText")),
            ("false_positive", "誤検知・除外", "False Positive", summary.falsePositive, .secondary),
        ]
        return LazyVGrid(
            columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: 7),
            spacing: 8
        ) {
            ForEach(items, id: \.id) { item in
                let active = selectedStage == item.id
                Button {
                    selectedStage = item.id
                } label: {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(english ? item.en : item.ja)
                            .uiFont(.caption2.weight(.semibold))
                            .foregroundStyle(active ? item.color : .secondary)
                            .lineLimit(1)
                        Text("\(item.count)")
                            .uiFont(.title3.bold().monospacedDigit())
                            .foregroundStyle(item.count > 0 ? (active ? item.color : .primary) : .secondary)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        active ? item.color.opacity(0.14) : Color(nsColor: .controlBackgroundColor),
                        in: RoundedRectangle(cornerRadius: 9)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 9)
                            .stroke(active ? item.color.opacity(0.65) : Color.secondary.opacity(0.22), lineWidth: active ? 1.5 : 1)
                    )
                }
                .buttonStyle(.plain)
            }
        }
    }

    private var filterRow: some View {
        HStack(spacing: 10) {
            Picker("", selection: $selectedRepo) {
                Text(t("全リポジトリ (\(repoOptions.count))", "All Repositories (\(repoOptions.count))")).tag("__ALL__")
                ForEach(repoOptions, id: \.self) { r in
                    Text(r).tag(r)
                }
            }
            .labelsHidden()
            .controlSize(.small)
            .frame(minWidth: 180, maxWidth: 260)

            TextField(t("タイトル・ファイル・OWASP で検索…", "Search title, file, or OWASP…"), text: $searchText)
                .textFieldStyle(.roundedBorder)
                .controlSize(.small)
                .frame(maxWidth: 320)

            Spacer()
            Text(t("表示: \(filteredTasks.count) 件", "Showing \(filteredTasks.count)"))
                .uiFont(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
    }

    private var emptyStateCard: some View {
        VStack(spacing: 8) {
            Image(systemName: "checkmark.seal.fill")
                .uiFont(.title2)
                .foregroundStyle(SemanticColors.role("successText"))
            Text(t("該当するタスクはありません", "No tasks match the current filter"))
                .uiFont(.subheadline.weight(.semibold))
            Text(t("P0/P1 の新規指摘が検出されると自動的にここへ起票されます。", "New P0/P1 findings are automatically ingested here on scan."))
                .uiFont(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, minHeight: 140)
        .padding(16)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
    }

    // MARK: - Task Card

    private func taskCard(_ task: OrchestratorTask) -> some View {
        let tierCol: Color = task.priorityTier == "P0" ? Color(red: 0.92, green: 0.24, blue: 0.28) : .orange
        let stMeta = stageDisplay(task.stage)
        let isBusy = busyTaskId == task.id
        let showDraft = expandedDraftIds.contains(task.id)
        let showHist = expandedHistoryIds.contains(task.id)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 8) {
                Text(task.priorityTier)
                    .uiFont(.caption2.monospaced().bold())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(tierCol.opacity(0.18), in: Capsule())
                    .foregroundStyle(tierCol)

                Text(stMeta.label)
                    .uiFont(.caption2.weight(.semibold))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(stMeta.color.opacity(0.16), in: Capsule())
                    .foregroundStyle(stMeta.color)

                if !task.owaspId.isEmpty {
                    let ov = task.owaspVersion.isEmpty ? "2025" : task.owaspVersion
                    let ol = english ? task.owaspLabelEn : task.owaspLabelJa
                    Text("OWASP \(task.owaspId)")
                        .uiFont(.caption2.monospaced().weight(.medium))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.14), in: Capsule())
                        .foregroundStyle(.secondary)
                        .help("OWASP Top 10:\(ov) — \(task.owaspId): \(ol)")
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(task.title)
                        .uiFont(.subheadline.weight(.semibold))
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 6) {
                        Button {
                            if !task.diagramId.isEmpty {
                                onOpenRepo(task.diagramId)
                            }
                        } label: {
                            Text(task.repo)
                                .uiFont(.caption.weight(.medium))
                                .foregroundStyle(SemanticColors.role("actionText"))
                        }
                        .buttonStyle(.plain)
                        if !task.file.isEmpty {
                            Text("· \(task.file)")
                                .uiFont(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                }
                Spacer(minLength: 8)
                if isBusy {
                    ProgressView().controlSize(.small)
                }
            }

            if !task.incompleteScanNote.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .uiFont(.caption2)
                        .foregroundStyle(.orange)
                    Text(task.incompleteScanNote)
                        .uiFont(.caption2)
                        .foregroundStyle(.orange)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
            }

            if let vr = task.verifierResult {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: vr.consensus == "agreed_false_positive" ? "checkmark.shield" : "sparkles")
                        .uiFont(.caption)
                        .foregroundStyle(SemanticColors.role("infoText"))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(t("AI 検証結果: \(vr.consensusLabel)", "AI Verification: \(vr.consensusLabel)"))
                            .uiFont(.caption.weight(.semibold))
                        if !vr.summary.isEmpty {
                            Text(vr.summary)
                                .uiFont(.caption2)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.secondary.opacity(0.07), in: RoundedRectangle(cornerRadius: 8))
            }

            // Action & Human Approval Gate row
            HStack(spacing: 8) {
                if task.stage == "triage" {
                    Button {
                        Task { await triggerBatchVerify(taskIds: [task.id]) }
                    } label: {
                        Label(t("AI 検証を実行", "Run AI Verify"), systemImage: "sparkles")
                            .uiFont(.caption)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(verifier.running || isBusy)

                    Button {
                        Task { await postDismiss(taskId: task.id, suppress: true) }
                    } label: {
                        Text(t("誤検知として却下", "Dismiss FP"))
                            .uiFont(.caption)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isBusy)
                } else if task.stage == "awaiting_approval" {
                    Button {
                        Task { await postApprove(taskId: task.id, createIssue: false) }
                    } label: {
                        Label(t("承認して修正開始", "Approve & Start"), systemImage: "checkmark.circle.fill")
                            .uiFont(.caption.weight(.semibold))
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(isBusy)

                    if task.repo.contains("/") {
                        Button {
                            Task { await postApprove(taskId: task.id, createIssue: true) }
                        } label: {
                            Label(t("承認＋GitHub Issue 作成", "Approve + GitHub Issue"), systemImage: "arrow.up.right.square")
                                .uiFont(.caption)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(isBusy)
                    }

                    Button {
                        Task { await postDismiss(taskId: task.id, suppress: true) }
                    } label: {
                        Text(t("誤検知として却下", "Dismiss FP"))
                            .uiFont(.caption)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isBusy)
                } else if task.stage == "in_progress" {
                    if let urlStr = task.issueUrl, let url = URL(string: urlStr), !urlStr.isEmpty {
                        Link(destination: url) {
                            Label(t("GitHub Issue を開く", "Open GitHub Issue"), systemImage: "arrow.up.right.square")
                                .uiFont(.caption)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    Text(t("完全再スキャンで自動クローズ待機中", "Waiting for complete re-scan to auto-close"))
                        .uiFont(.caption2)
                        .foregroundStyle(.secondary)
                } else if task.stage == "verified_closed" || task.stage == "false_positive" {
                    Button {
                        Task { await postReopen(taskId: task.id) }
                    } label: {
                        Label(t("再オープン", "Reopen"), systemImage: "arrow.uturn.backward")
                            .uiFont(.caption)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isBusy)
                    if let commit = task.closedCommit, !commit.isEmpty {
                        Text(t("確認コミット: \(commit)", "Verified at \(commit)"))
                            .uiFont(.caption2.monospaced())
                            .foregroundStyle(SemanticColors.role("successText"))
                    }
                }

                Spacer()

                if let draft = task.remediationDraft {
                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(draft.prBody, forType: .string)
                        toastMessage = t("PR / 修正ドラフトをクリップボードにコピーしました", "Copied PR / remediation draft to clipboard")
                    } label: {
                        Label(t("ドラフトコピー", "Copy Draft"), systemImage: "doc.on.doc")
                            .uiFont(.caption2)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button {
                        if showDraft { expandedDraftIds.remove(task.id) } else { expandedDraftIds.insert(task.id) }
                    } label: {
                        Text(showDraft ? t("ドラフトを隠す", "Hide Draft") : t("PR ドラフト", "PR Draft"))
                            .uiFont(.caption2)
                    }
                    .buttonStyle(.link)
                }

                if !task.history.isEmpty {
                    Button {
                        if showHist { expandedHistoryIds.remove(task.id) } else { expandedHistoryIds.insert(task.id) }
                    } label: {
                        Text(showHist ? t("履歴を隠す", "Hide Log") : t("履歴 (\(task.history.count))", "Log (\(task.history.count))"))
                            .uiFont(.caption2)
                    }
                    .buttonStyle(.link)
                }
            }

            if showDraft, let draft = task.remediationDraft {
                VStack(alignment: .leading, spacing: 6) {
                    Text("\(t("推奨ブランチ", "Branch")): \(draft.branchName)")
                        .uiFont(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                    Text(draft.prTitle)
                        .uiFont(.caption.weight(.semibold))
                    ForEach(draft.checklist, id: \.self) { step in
                        HStack(alignment: .top, spacing: 5) {
                            Text("•").uiFont(.caption2).foregroundStyle(.secondary)
                            Text(step).uiFont(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(nsColor: .textBackgroundColor).opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
            }

            if showHist {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(task.history.reversed()) { ev in
                        HStack(spacing: 6) {
                            Text(String(ev.at.prefix(19)).replacingOccurrences(of: "T", with: " "))
                                .uiFont(.caption2.monospacedDigit())
                                .foregroundStyle(.tertiary)
                            Text("[\(ev.actor)]")
                                .uiFont(.caption2.monospaced().weight(.semibold))
                                .foregroundStyle(.secondary)
                            Text(ev.detail.isEmpty ? ev.action : ev.detail)
                                .uiFont(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                        }
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))
            }
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.secondary.opacity(0.24), lineWidth: 1))
    }

    private func stageDisplay(_ stage: String) -> (label: String, color: Color) {
        switch stage {
        case "triage": return (t("未検証", "Triage"), .orange)
        case "verifying": return (t("AI 検証中", "Verifying"), SemanticColors.role("infoText"))
        case "awaiting_approval": return (t("人間承認待ち", "Awaiting Approval"), Color(red: 0.92, green: 0.24, blue: 0.28))
        case "in_progress": return (t("修正中", "In Progress"), SemanticColors.role("actionText"))
        case "verified_closed": return (t("再スキャン確認済", "Verified Closed"), SemanticColors.role("successText"))
        case "false_positive": return (t("誤検知・除外", "False Positive"), .secondary)
        default: return (stage, .secondary)
        }
    }

    // MARK: - Networking

    private func applyBoard(_ board: OrchestratorBoardResponse) {
        tasks = board.tasks
        summary = board.summary
        verifier = board.verifier
        if let err = board.issueError, !err.isEmpty {
            toastMessage = t("承認完了（GitHub Issue 作成エラー: \(err)）", "Approved (GitHub Issue error: \(err))")
        }
        if board.verifier.running {
            schedulePollIfNeeded()
        } else {
            pollTask?.cancel()
            pollTask = nil
        }
    }

    private func schedulePollIfNeeded() {
        guard pollTask == nil else { return }
        pollTask = Task {
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                if Task.isCancelled { break }
                await loadTasks(silent: true)
                if !verifier.running { break }
            }
            await MainActor.run { pollTask = nil }
        }
    }

    private func loadTasks(silent: Bool = false) async {
        guard let url = URL(string: "http://127.0.0.1:\(port)/api/orchestrator/tasks") else { return }
        if !silent { await MainActor.run { loading = true } }
        defer { if !silent { Task { @MainActor in loading = false } } }
        do {
            let (data, _) = try await URLSession.shared.data(from: url)
            let decoded = try JSONDecoder().decode(OrchestratorBoardResponse.self, from: data)
            await MainActor.run { applyBoard(decoded) }
        } catch {
            // Non-fatal
        }
    }

    private func triggerBatchVerify(taskIds: [String]?) async {
        guard let url = URL(string: "http://127.0.0.1:\(port)/api/orchestrator/verify") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        var payload: [String: Any] = ["limit": 10]
        if let ids = taskIds { payload["task_ids"] = ids }
        req.httpBody = try? JSONSerialization.data(withJSONObject: payload)
        _ = try? await URLSession.shared.data(for: req)
        await MainActor.run {
            toastMessage = t("AI クロスチェック検証を開始しました", "Started AI cross-check verification")
        }
        await loadTasks(silent: true)
        await MainActor.run { schedulePollIfNeeded() }
    }

    private func postApprove(taskId: String, createIssue: Bool) async {
        guard let url = URL(string: "http://127.0.0.1:\(port)/api/orchestrator/approve") else { return }
        await MainActor.run { busyTaskId = taskId }
        defer { Task { @MainActor in busyTaskId = nil } }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: [
            "task_id": taskId,
            "create_issue": createIssue,
            "assign_copilot": true,
        ])
        do {
            let (data, _) = try await URLSession.shared.data(for: req)
            let decoded = try JSONDecoder().decode(OrchestratorBoardResponse.self, from: data)
            await MainActor.run {
                toastMessage = createIssue
                    ? t("承認し、修正中（GitHub Issue 連携）へ移行しました", "Approved and moved to In Progress (GitHub Issue)")
                    : t("承認し、修正中へ移行しました（修正依頼トラッカーと同期済）", "Approved and moved to In Progress")
                applyBoard(decoded)
            }
        } catch {
            // Non-fatal
        }
    }

    private func postDismiss(taskId: String, suppress: Bool) async {
        guard let url = URL(string: "http://127.0.0.1:\(port)/api/orchestrator/dismiss") else { return }
        await MainActor.run { busyTaskId = taskId }
        defer { Task { @MainActor in busyTaskId = nil } }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: [
            "task_id": taskId,
            "suppress": suppress,
        ])
        do {
            let (data, _) = try await URLSession.shared.data(for: req)
            let decoded = try JSONDecoder().decode(OrchestratorBoardResponse.self, from: data)
            await MainActor.run {
                toastMessage = t("誤検知として除外しました", "Dismissed as false positive")
                applyBoard(decoded)
            }
        } catch {
            // Non-fatal
        }
    }

    private func postReopen(taskId: String) async {
        guard let url = URL(string: "http://127.0.0.1:\(port)/api/orchestrator/reopen") else { return }
        await MainActor.run { busyTaskId = taskId }
        defer { Task { @MainActor in busyTaskId = nil } }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["task_id": taskId])
        do {
            let (data, _) = try await URLSession.shared.data(for: req)
            let decoded = try JSONDecoder().decode(OrchestratorBoardResponse.self, from: data)
            await MainActor.run {
                toastMessage = t("タスクを未検証へ再オープンしました", "Reopened task to Triage")
                applyBoard(decoded)
            }
        } catch {
            // Non-fatal
        }
    }
}
