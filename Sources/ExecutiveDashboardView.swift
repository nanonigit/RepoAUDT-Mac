import AppKit
import Charts
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Data Models (Decoupled from WorkspaceView private structs)

struct ExecRepoSummary: Identifiable, Hashable {
    let id: String
    let name: String
    let riskScore: Int
    let releaseGate: String
    let p0: Int
    let p1: Int
    let p2: Int
    let p3: Int
    let coverageCompact: String
    let analyzedAt: String?
    let remediationRequestedCount: Int
    let remediationOverdueCount: Int
    let remediationResolvedCount: Int
    let pendingRevocationsCount: Int
    let confirmedRevocationsCount: Int

    var totalFindings: Int { p0 + p1 + p2 + p3 }
}

struct ExecHistoryPoint: Identifiable {
    let id: String
    let date: Date
    let orgRiskScore: Int
    let orgP0: Int
    let orgP1: Int
    let newCount: Int
    let resolvedCount: Int
}

struct ExecResolvedFinding: Identifiable {
    let id: String
    let title: String
    let file: String
    let severity: String
    let requiresRevoke: Bool
}

struct ExecCommitEvent: Identifiable {
    let id: String
    let repo: String
    let oldCommit: String
    let newCommit: String
    let timeLabel: String
    let relativeLabel: String
    let phaseLabel: String
    let phaseColor: Color
    let phase: String
    let allTimes: String
    let resolvedCount: Int
    let findings: Int
    let resolvedFindings: [ExecResolvedFinding]
}

struct ExecutiveDashboardSnapshot {
    let repos: [ExecRepoSummary]
    let history: [ExecHistoryPoint]
    let recentUpdates: [ExecCommitEvent]
    let totalRecentUpdatesCount: Int
    let remediationRequestedCount: Int
    let remediationOverdueCount: Int
    let remediationResolvedCount: Int
    let pendingRevocationsCount: Int
    let confirmedRevocationsCount: Int
    let threatMatchedCount: Int
    let threatTotalCount: Int
    let latestAnalyzedLabel: String
    let monitorEnabled: Bool
    let monitorIntervalSec: Int
    let monitorChecking: Bool
    let monitorSummary: String
    let monitorProgressLabel: String
    let monitorCheckTotal: Int
}

struct ExecutiveDashboardActions {
    let onOpenTier: (_ tier: String, _ repoId: String?, _ title: String) -> Void
    let onOpenRepo: (_ repoId: String) -> Void
    let onOpenRemediationTracker: () -> Void
    let onTriggerMonitorCheck: () -> Void
    let onUpdateMonitorConfig: (_ enabled: Bool, _ intervalSec: Int) -> Void
    let onOpenAuditList: () -> Void
    let onSwitchToClassic: (_ targetTab: String?) -> Void
}

// MARK: - NetworkPNTR-Inspired Executive Dashboard

struct ExecutiveDashboardView: View {
    let snapshot: ExecutiveDashboardSnapshot
    let english: Bool
    @Binding var selectedRangeRaw: String
    @Binding var selectedChartMode: String
    @Binding var monitorScope: MonitorScope
    let actions: ExecutiveDashboardActions

    @State private var selectedRepoFilter: String = "__ALL__"
    @State private var selectedGateDetail: String? = nil
    @State private var expandedResolvedEventIds: Set<String> = []

    // Unified reorderable block layout persistence & drag state (2 full-width + 6 half-width cards)
    static let fullWidthBlockIds: Set<String> = [
        "ops_status",
        "priority_kpis",
    ]
    static let defaultBlockOrder: [String] = [
        "ops_status",
        "priority_kpis",
        "priority_donut",
        "recent_activity",
        "top_risk_repos",
        "coverage_gate",
        "trend_chart",
        "remediation_threat",
    ]

    @AppStorage("executiveDashboardBlockOrder") private var blockOrderRaw: String = ExecutiveDashboardView.defaultBlockOrder.joined(separator: ",")

    @State private var draggingBlockId: String? = nil
    @State private var dropTargetBlockId: String? = nil

    private static func normalizedOrder(raw: String, defaults: [String]) -> [String] {
        let validSet = Set(defaults)
        var seen = Set<String>()
        var result: [String] = []
        for token in raw.split(separator: ",") {
            let id = token.trimmingCharacters(in: .whitespacesAndNewlines)
            if validSet.contains(id), seen.insert(id).inserted {
                result.append(id)
            }
        }
        for id in defaults where seen.insert(id).inserted {
            result.append(id)
        }
        return result
    }

    private var orderedBlockIds: [String] {
        Self.normalizedOrder(raw: blockOrderRaw, defaults: Self.defaultBlockOrder)
    }

    private var isLayoutCustomized: Bool {
        orderedBlockIds != Self.defaultBlockOrder
    }

    private func resetLayout() {
        withAnimation(.spring(response: 0.25, dampingFraction: 0.85)) {
            blockOrderRaw = Self.defaultBlockOrder.joined(separator: ",")
        }
    }

    private func makeBlockDragProvider(for blockId: String) -> NSItemProvider {
        draggingBlockId = blockId
        dropTargetBlockId = nil
        let provider = NSItemProvider(object: ("block:\(blockId)") as NSString)
        DragSessionCleanupToken.attach(to: provider) { [blockId] in
            if draggingBlockId == blockId {
                draggingBlockId = nil
            }
            dropTargetBlockId = nil
        }
        return provider
    }

    private enum DashboardLayoutChunk: Identifiable {
        case fullWidth(String)
        case cardGrid(index: Int, cardIds: [String])

        var id: String {
            switch self {
            case .fullWidth(let blockId): return "full:\(blockId)"
            case .cardGrid(let index, _): return "grid:\(index)"
            }
        }
    }

    private var layoutChunks: [DashboardLayoutChunk] {
        var chunks: [DashboardLayoutChunk] = []
        var currentCards: [String] = []
        var gridIndex = 0
        for blockId in orderedBlockIds {
            if Self.fullWidthBlockIds.contains(blockId) {
                if !currentCards.isEmpty {
                    chunks.append(.cardGrid(index: gridIndex, cardIds: currentCards))
                    gridIndex += 1
                    currentCards = []
                }
                chunks.append(.fullWidth(blockId))
            } else {
                currentCards.append(blockId)
            }
        }
        if !currentCards.isEmpty {
            chunks.append(.cardGrid(index: gridIndex, cardIds: currentCards))
        }
        return chunks
    }

    private func t(_ ja: String, _ en: String) -> String { english ? en : ja }

    private var filteredRepos: [ExecRepoSummary] {
        if selectedRepoFilter == "__ALL__" {
            return snapshot.repos
        }
        return snapshot.repos.filter { $0.id == selectedRepoFilter }
    }

    private var isSingleRepoSelected: Bool { selectedRepoFilter != "__ALL__" }

    private var p0Total: Int { filteredRepos.reduce(0) { $0 + $1.p0 } }
    private var p1Total: Int { filteredRepos.reduce(0) { $0 + $1.p1 } }
    private var p2Total: Int { filteredRepos.reduce(0) { $0 + $1.p2 } }
    private var p3Total: Int { filteredRepos.reduce(0) { $0 + $1.p3 } }
    private var totalFindings: Int { p0Total + p1Total + p2Total + p3Total }

    // Organization-wide totals (always across all repos, used for org-wide time-series trend)
    private var orgP0Total: Int { snapshot.repos.reduce(0) { $0 + $1.p0 } }
    private var orgP1Total: Int { snapshot.repos.reduce(0) { $0 + $1.p1 } }
    private var orgAvgRiskScore: Int {
        guard !snapshot.repos.isEmpty else { return 0 }
        let sum = snapshot.repos.reduce(0) { $0 + $1.riskScore }
        return Int((Double(sum) / Double(snapshot.repos.count)).rounded())
    }

    // Scoped remediation & revocation counts
    private var scopedRequestedCount: Int {
        isSingleRepoSelected ? filteredRepos.reduce(0) { $0 + $1.remediationRequestedCount } : snapshot.remediationRequestedCount
    }
    private var scopedOverdueCount: Int {
        isSingleRepoSelected ? filteredRepos.reduce(0) { $0 + $1.remediationOverdueCount } : snapshot.remediationOverdueCount
    }
    private var scopedResolvedCount: Int {
        isSingleRepoSelected ? filteredRepos.reduce(0) { $0 + $1.remediationResolvedCount } : snapshot.remediationResolvedCount
    }
    private var scopedPendingRevocationsCount: Int {
        isSingleRepoSelected ? filteredRepos.reduce(0) { $0 + $1.pendingRevocationsCount } : snapshot.pendingRevocationsCount
    }
    private var scopedConfirmedRevocationsCount: Int {
        isSingleRepoSelected ? filteredRepos.reduce(0) { $0 + $1.confirmedRevocationsCount } : snapshot.confirmedRevocationsCount
    }

    private var filteredRecentUpdates: [ExecCommitEvent] {
        guard isSingleRepoSelected, let repoName = filteredRepos.first?.name else {
            return snapshot.recentUpdates
        }
        return snapshot.recentUpdates.filter { $0.repo.caseInsensitiveCompare(repoName) == .orderedSame }
    }

    private var recentUpdatesTotalCount: Int {
        isSingleRepoSelected ? filteredRecentUpdates.count : snapshot.totalRecentUpdatesCount
    }

    private var avgRiskScore: Int {
        guard !filteredRepos.isEmpty else { return 0 }
        let sum = filteredRepos.reduce(0) { $0 + $1.riskScore }
        return Int((Double(sum) / Double(filteredRepos.count)).rounded())
    }

    private var blockCount: Int { filteredRepos.filter { $0.releaseGate == "BLOCK" }.count }
    private var warnCount: Int { filteredRepos.filter { $0.releaseGate == "WARN" }.count }
    private var passCount: Int { filteredRepos.filter { $0.releaseGate != "BLOCK" && $0.releaseGate != "WARN" }.count }

    private var selectedRepoIdOrNil: String? {
        selectedRepoFilter == "__ALL__" ? nil : selectedRepoFilter
    }

    private var selectedRepoNamePrefix: String {
        if let repo = filteredRepos.first, selectedRepoFilter != "__ALL__" {
            return "\(repo.name) — "
        }
        return ""
    }

    private static let rangeOptions: [(id: String, ja: String, en: String, days: Double)] = [
        ("1y", "1年", "1Y", 365),
        ("6m", "6ヶ月", "6M", 180),
        ("3m", "3ヶ月", "3M", 90),
        ("1m", "1ヶ月", "1M", 30),
        ("2w", "2週間", "2W", 14),
        ("1w", "1週間", "1W", 7),
        ("3d", "3日", "3D", 3),
        ("1d", "1日", "1D", 1),
    ]

    private var selectedRangeDays: Double {
        Self.rangeOptions.first(where: { $0.id == selectedRangeRaw })?.days ?? 7
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            filterBar

            // Unified 8-block reorderable layout (full-width strips + auto-chunked 2-column card grids)
            ForEach(layoutChunks) { chunk in
                switch chunk {
                case .fullWidth(let blockId):
                    topStripView(for: blockId)
                case .cardGrid(_, let cardIds):
                    LazyVGrid(columns: twoColumnGrid, spacing: 14) {
                        ForEach(cardIds, id: \.self) { cardId in
                            dashboardCard(for: cardId)
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func dashboardCard(for id: String) -> some View {
        switch id {
        case "priority_donut":
            priorityDonutCard
        case "recent_activity":
            recentActivityCard
        case "top_risk_repos":
            topRiskReposCard
        case "coverage_gate":
            coverageAndGateCard
        case "trend_chart":
            trendChartCard
        case "remediation_threat":
            remediationAndThreatCard
        default:
            EmptyView()
        }
    }

    private var twoColumnGrid: [GridItem] {
        [
            GridItem(.flexible(minimum: 340), spacing: 14, alignment: .top),
            GridItem(.flexible(minimum: 340), spacing: 14, alignment: .top),
        ]
    }

    private static let monitorIntervalOptions: [(sec: Int, ja: String, en: String)] = [
        (300, "5分", "5m"),
        (900, "15分", "15m"),
        (1800, "30分", "30m"),
        (3600, "1時間", "1h"),
        (10800, "3時間", "3h"),
        (21600, "6時間", "6h"),
        (86400, "24時間", "24h"),
    ]

    private func monitorIntervalLabel(_ sec: Int) -> String {
        if let opt = Self.monitorIntervalOptions.first(where: { $0.sec == sec }) {
            return english ? opt.en : opt.ja
        }
        if sec >= 3600 {
            let h = max(1, sec / 3600)
            return english ? "\(h)h" : "\(h)時間"
        }
        let m = max(1, sec / 60)
        return english ? "\(m)m" : "\(m)分"
    }

    // MARK: - Top Common Filter Bar

    private var filterBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 6) {
                Text(t("対象:", "Scope:"))
                    .uiFont(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .fixedSize()
                Picker("", selection: $selectedRepoFilter) {
                    Text(t("全リポジトリ (\(snapshot.repos.count))", "All Repositories (\(snapshot.repos.count))"))
                        .tag("__ALL__")
                    ForEach(snapshot.repos.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }) { repo in
                        Text(repo.name).tag(repo.id)
                    }
                }
                .labelsHidden()
                .controlSize(.small)
                .frame(minWidth: 155, maxWidth: 225)
            }

            if !snapshot.latestAnalyzedLabel.isEmpty {
                Divider().frame(height: 16)
                HStack(spacing: 4) {
                    Image(systemName: "clock")
                        .uiFont(.caption)
                        .foregroundStyle(.tertiary)
                    Text(t("最新解析: \(snapshot.latestAnalyzedLabel)", "Latest: \(snapshot.latestAnalyzedLabel)"))
                        .uiFont(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: 6)

            if isLayoutCustomized {
                Button {
                    resetLayout()
                } label: {
                    Label(t("配置をリセット", "Reset Layout"), systemImage: "arrow.counterclockwise")
                        .uiFont(.caption)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .fixedSize()
                .help(t("カードの並び順を初期配置に戻します", "Restore default dashboard layout"))
                Divider().frame(height: 16)
            }

            HStack(spacing: 8) {
                if snapshot.monitorChecking && snapshot.monitorCheckTotal > 0 {
                    Circle()
                        .fill(snapshot.monitorEnabled ? SemanticColors.role("successText") : Color.secondary.opacity(0.5))
                        .frame(width: 7, height: 7)
                    Text(snapshot.monitorProgressLabel)
                        .uiFont(.caption.monospacedDigit())
                        .foregroundStyle(SemanticColors.role("infoText"))
                        .lineLimit(1)
                        .fixedSize()
                } else {
                    let intervalText = monitorIntervalLabel(snapshot.monitorIntervalSec)
                    Menu {
                        Button {
                            actions.onUpdateMonitorConfig(!snapshot.monitorEnabled, snapshot.monitorIntervalSec)
                        } label: {
                            Label(
                                snapshot.monitorEnabled
                                    ? t("コミット監視を OFF にする", "Turn Monitor OFF")
                                    : t("コミット監視を ON にする", "Turn Monitor ON"),
                                systemImage: snapshot.monitorEnabled ? "pause.circle" : "play.circle"
                            )
                        }
                        Divider()
                        ForEach(Self.monitorIntervalOptions, id: \.sec) { opt in
                            Button {
                                actions.onUpdateMonitorConfig(snapshot.monitorEnabled, opt.sec)
                            } label: {
                                if snapshot.monitorIntervalSec == opt.sec {
                                    Label(t("\(opt.ja)ごと", "Every \(opt.en)"), systemImage: "checkmark")
                                } else {
                                    Text(t("\(opt.ja)ごと", "Every \(opt.en)"))
                                }
                            }
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Circle()
                                .fill(snapshot.monitorEnabled ? SemanticColors.role("successText") : Color.secondary.opacity(0.5))
                                .frame(width: 7, height: 7)
                            Text(
                                snapshot.monitorEnabled
                                    ? t("コミット監視 ON（\(intervalText)ごと）", "Monitor ON (every \(intervalText))")
                                    : t("コミット監視 OFF", "Monitor OFF")
                            )
                            .uiFont(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            Image(systemName: "chevron.down")
                                .uiFont(.system(size: 8, weight: .semibold))
                                .foregroundStyle(.tertiary)
                        }
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                    }
                    .menuStyle(.button)
                    .buttonStyle(.plain)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .help(t("クリックして監視の ON/OFF やチェック間隔を変更", "Click to toggle commit monitor or change check interval"))
                }
                Button {
                    actions.onTriggerMonitorCheck()
                } label: {
                    if snapshot.monitorChecking {
                        ProgressView().controlSize(.small)
                    } else {
                        Label(t("今すぐ確認", "Check"), systemImage: "arrow.triangle.2.circlepath")
                            .uiFont(.caption)
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .fixedSize()
                .disabled(snapshot.monitorChecking)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(.separator.opacity(0.45)))
    }

    // MARK: - Full-Width KPI Strips (2 Distinct Groups)

    @ViewBuilder
    private func topStripView(for stripId: String) -> some View {
        switch stripId {
        case "ops_status":
            kpiGroupContainer(
                stripId: "ops_status",
                title: t("運用ステータス", "Operations Status"),
                icon: "gauge.with.dots.needle.33percent",
                badge: nil
            ) {
                LazyVGrid(
                    columns: Array(repeating: GridItem(.flexible(), spacing: 10, alignment: .top), count: 2),
                    spacing: 10
                ) {
                    execKpiCard(
                        title: t("対象リポジトリ", "Repositories"),
                        value: "\(filteredRepos.count)",
                        detail: "🔴 \(blockCount) · 🟡 \(warnCount) · 🟢 \(passCount)",
                        icon: "folder.fill",
                        accent: SemanticColors.role("infoText"),
                        highlight: false
                    ) {
                        actions.onOpenAuditList()
                    }

                    execKpiCard(
                        title: t("修正依頼・失効", "Remediation"),
                        value: "\(scopedRequestedCount)",
                        detail: t("3日超過 \(scopedOverdueCount) · 未失効 \(scopedPendingRevocationsCount)",
                                  "\(scopedOverdueCount) overdue · \(scopedPendingRevocationsCount) keys"),
                        icon: "paperplane.fill",
                        accent: scopedOverdueCount > 0 || scopedPendingRevocationsCount > 0 ? .orange : SemanticColors.role("infoText"),
                        highlight: scopedPendingRevocationsCount > 0
                    ) {
                        actions.onOpenRemediationTracker()
                    }
                }
            }
        case "priority_kpis":
            kpiGroupContainer(
                stripId: "priority_kpis",
                title: t("優先度別の指摘", "Findings by Priority"),
                icon: "exclamationmark.shield.fill",
                badge: t("計 \(totalFindings) 件", "\(totalFindings) total")
            ) {
                LazyVGrid(
                    columns: Array(repeating: GridItem(.flexible(), spacing: 10, alignment: .top), count: 4),
                    spacing: 10
                ) {
                    execKpiCard(
                        title: t("P0 緊急対応", "P0 Critical"),
                        value: "\(p0Total)",
                        detail: t("シークレット / マルウェア", "Secrets / Malware"),
                        icon: "flame.fill",
                        accent: p0Total > 0 ? Color(red: 0.92, green: 0.24, blue: 0.28) : .secondary,
                        highlight: p0Total > 0
                    ) {
                        actions.onOpenTier("P0", selectedRepoIdOrNil, "\(selectedRepoNamePrefix)" + t("P0 緊急対応一覧", "P0 Critical Findings"))
                    }

                    execKpiCard(
                        title: t("P1 最優先", "P1 High"),
                        value: "\(p1Total)",
                        detail: t("KEV / RCE / 認証バイパス", "KEV / RCE / Auth Bypass"),
                        icon: "exclamationmark.triangle.fill",
                        accent: p1Total > 0 ? .orange : .secondary,
                        highlight: p1Total > 0
                    ) {
                        actions.onOpenTier("P1", selectedRepoIdOrNil, "\(selectedRepoNamePrefix)" + t("P1 最優先対応一覧", "P1 High Findings"))
                    }

                    execKpiCard(
                        title: t("P2 計画対応", "P2 Planned"),
                        value: "\(p2Total)",
                        detail: t("CI/CD / IaC / 品質", "CI/CD / IaC / Quality"),
                        icon: "wrench.and.screwdriver.fill",
                        accent: p2Total > 0 ? .yellow : .secondary,
                        highlight: false
                    ) {
                        actions.onOpenTier("P2", selectedRepoIdOrNil, "\(selectedRepoNamePrefix)" + t("P2 計画対応一覧", "P2 Planned Findings"))
                    }

                    execKpiCard(
                        title: t("P3 低優先", "P3 Low"),
                        value: "\(p3Total)",
                        detail: t("開発ツール / テスト候補等", "Dev Tools / Test Candidates"),
                        icon: "info.circle.fill",
                        accent: p3Total > 0 ? SemanticColors.role("infoText") : .secondary,
                        highlight: false
                    ) {
                        actions.onOpenTier("P3", selectedRepoIdOrNil, "\(selectedRepoNamePrefix)" + t("P3 低優先一覧", "P3 Low Findings"))
                    }
                }
            }
        default:
            EmptyView()
        }
    }

    private func kpiGroupContainer<Content: View>(
        stripId: String,
        title: String,
        icon: String,
        badge: String?,
        @ViewBuilder content: () -> Content
    ) -> some View {
        let isDragging = draggingBlockId == stripId
        let isTargeted = dropTargetBlockId == stripId && draggingBlockId != nil && draggingBlockId != stripId
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                DragGripHandle(helpText: t("ドラッグして配置を変更", "Drag to reorder"))
                    .onDrag { makeBlockDragProvider(for: stripId) }
                Image(systemName: icon)
                    .uiFont(.caption2)
                    .foregroundStyle(.secondary)
                Text(title)
                    .uiFont(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                if let badge {
                    Text(badge)
                        .uiFont(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.12), in: Capsule())
                }
            }
            content()
        }
        .padding(10)
        .background(Color(nsColor: .controlBackgroundColor).opacity(0.45), in: RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(
                    isTargeted ? Color.accentColor.opacity(0.85) : Color.secondary.opacity(0.2),
                    lineWidth: isTargeted ? 2 : 1
                )
        )
        .opacity(isDragging ? 0.45 : 1.0)
        .onDrop(
            of: [.plainText],
            delegate: DashboardReorderDropDelegate(
                itemId: stripId,
                allowedIds: Self.defaultBlockOrder,
                draggingId: $draggingBlockId,
                dropTargetId: $dropTargetBlockId,
                getOrder: { orderedBlockIds },
                setOrder: { newOrder in
                    blockOrderRaw = newOrder.joined(separator: ",")
                }
            )
        )
    }

    private func execKpiCard(
        title: String,
        value: String,
        detail: String,
        icon: String,
        accent: Color,
        highlight: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Image(systemName: icon)
                        .uiFont(.caption)
                        .foregroundStyle(accent)
                    Text(title)
                        .uiFont(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer()
                    Image(systemName: "chevron.right")
                        .uiFont(.system(size: 9))
                        .foregroundStyle(.tertiary)
                }
                Text(value)
                    .uiFont(.title3.bold().monospacedDigit())
                    .foregroundStyle(highlight ? accent : .primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
                Text(detail)
                    .uiFont(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                highlight ? accent.opacity(0.11) : Color(nsColor: .controlBackgroundColor),
                in: RoundedRectangle(cornerRadius: 10)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .stroke(highlight ? accent.opacity(0.42) : Color.secondary.opacity(0.22), lineWidth: 1)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            hovering ? NSCursor.pointingHand.push() : NSCursor.pop()
        }
    }

    // MARK: - Row 2 Left: Priority Donut Chart (Swift Charts)

    private struct PrioritySlice: Identifiable {
        let id: String
        let tier: String
        let label: String
        let count: Int
        let color: Color
    }

    private var priorityDonutCard: some View {
        let slices: [PrioritySlice] = [
            PrioritySlice(id: "P0", tier: "P0", label: t("P0 緊急", "P0 Critical"), count: p0Total, color: Color(red: 0.92, green: 0.24, blue: 0.28)),
            PrioritySlice(id: "P1", tier: "P1", label: t("P1 最優先", "P1 High"), count: p1Total, color: .orange),
            PrioritySlice(id: "P2", tier: "P2", label: t("P2 計画対応", "P2 Planned"), count: p2Total, color: .yellow),
            PrioritySlice(id: "P3", tier: "P3", label: t("P3 低優先", "P3 Backlog"), count: p3Total, color: SemanticColors.role("infoText")),
        ]
        let nonZero = slices.filter { $0.count > 0 }

        return cardContainer(
            cardId: "priority_donut",
            title: t("優先度別の指摘構成 (P0〜P3)", "Findings by Priority (P0–P3)"),
            subtitle: t("凡例をクリックして該当優先度の詳細一覧へ遷移", "Click any priority row to drill down"),
            badgeText: t("計 \(totalFindings) 件", "\(totalFindings) total"),
            actionTitle: t("P0/P1 を表示", "View P0/P1")
        ) {
            actions.onOpenTier("HIGH_CRIT", selectedRepoIdOrNil, "\(selectedRepoNamePrefix)" + t("P0 / P1 要対応一覧", "P0 / P1 Actionable Findings"))
        } content: {
            if totalFindings == 0 {
                emptyState(icon: "checkmark.shield.fill", text: t("有効な指摘はありません", "No active findings"))
            } else {
                HStack(alignment: .center, spacing: 20) {
                    ZStack {
                        Chart(nonZero) { slice in
                            SectorMark(
                                angle: .value("Count", slice.count),
                                innerRadius: .ratio(0.62),
                                angularInset: 1.5
                            )
                            .cornerRadius(3)
                            .foregroundStyle(slice.color)
                        }
                        .frame(width: 146, height: 146)

                        VStack(spacing: 1) {
                            Text("\(totalFindings)")
                                .uiFont(.title2.bold().monospacedDigit())
                            Text(t("総指摘", "Total"))
                                .uiFont(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }

                    VStack(alignment: .leading, spacing: 7) {
                        ForEach(slices) { slice in
                            let pct = totalFindings > 0 ? Int((Double(slice.count) / Double(totalFindings) * 100.0).rounded()) : 0
                            Button {
                                actions.onOpenTier(slice.tier, selectedRepoIdOrNil, "\(selectedRepoNamePrefix)\(slice.label)")
                            } label: {
                                HStack(spacing: 8) {
                                    Circle()
                                        .fill(slice.color)
                                        .frame(width: 8, height: 8)
                                    Text(slice.label)
                                        .uiFont(.caption.weight(.medium))
                                        .foregroundStyle(.primary)
                                    Spacer()
                                    Text("\(slice.count)")
                                        .uiFont(.caption.bold().monospacedDigit())
                                        .foregroundStyle(slice.count > 0 ? slice.color : .secondary)
                                    Text("(\(pct)%)")
                                        .uiFont(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                        .frame(width: 38, alignment: .trailing)
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                            }
                            .buttonStyle(.plain)
                            .onHover { h in h ? NSCursor.pointingHand.push() : NSCursor.pop() }
                        }
                    }
                    .frame(maxWidth: .infinity)
                }
            }
        }
    }

    // MARK: - Row 2 Right: Recent Commit Activity

    @Environment(\.uiFontScale) private var activityFontScale

    private var activityRowHeight: CGFloat { 10 + 40 * CGFloat(activityFontScale) }

    private var recentActivityCard: some View {
        let events = Array(filteredRecentUpdates.prefix(5))
        return cardContainer(
            cardId: "recent_activity",
            title: t("直近のコミット監視 & 解消ログ", "Recent Commit Activity"),
            subtitle: snapshot.monitorSummary.isEmpty ? t("新着コミットの自動再監査結果", "Automatic re-audit on new commits") : snapshot.monitorSummary,
            badgeText: t("\(recentUpdatesTotalCount) 件", "\(recentUpdatesTotalCount) events"),
            actionTitle: t("詳細ログ", "Full Log")
        ) {
            actions.onSwitchToClassic("monitor")
        } content: {
            MonitorScopePicker(scope: $monitorScope, english: english)
            // Reserve five rows and four gaps even when the selected scope is empty.
            ScrollView(.vertical) {
                activityRows(events)
            }
            .id(monitorScope)
            .scrollBounceBehavior(.basedOnSize)
            .frame(height: activityRowHeight * 5 + 4 * 6, alignment: .top)
        }
    }

    @ViewBuilder
    private func activityRows(_ events: [ExecCommitEvent]) -> some View {
        if events.isEmpty {
            emptyState(icon: "clock.arrow.circlepath", text: t("該当する履歴はありません", "No matching events"))
        } else {
            VStack(alignment: .leading, spacing: 6) {
                ForEach(events) { ev in
                    let isExpanded = expandedResolvedEventIds.contains(ev.id)
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Image(systemName: ev.resolvedCount > 0 ? "checkmark.seal.fill" : "arrow.triangle.branch")
                                .uiFont(.caption)
                                .foregroundStyle(ev.resolvedCount > 0 ? SemanticColors.role("successText") : SemanticColors.role("infoText"))
                            VStack(alignment: .leading, spacing: 1) {
                                if monitorScope != .commits {
                                    Text(ev.phaseLabel).uiFont(.caption2.bold()).foregroundStyle(ev.phaseColor)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                Text(ev.repo)
                                    .uiFont(.caption.weight(.semibold))
                                    .lineLimit(1)
                                HStack(spacing: 5) {
                                    if !ev.oldCommit.isEmpty || !ev.newCommit.isEmpty {
                                        Text(ev.oldCommit.isEmpty ? ev.newCommit : "\(ev.oldCommit)→\(ev.newCommit)")
                                            .uiFont(.caption2.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    if !ev.timeLabel.isEmpty {
                                        let rel = ev.relativeLabel.isEmpty ? "" : " (\(ev.relativeLabel))"
                                        Text("· \(ev.timeLabel)\(rel)")
                                            .uiFont(.caption2.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    } else if !ev.relativeLabel.isEmpty {
                                        Text("· \(ev.relativeLabel)")
                                            .uiFont(.caption2)
                                            .foregroundStyle(.tertiary)
                                    }
                                }
                            }.help(ev.allTimes)
                            Spacer()
                            if ev.resolvedCount > 0 {
                                Button {
                                    withAnimation(.easeInOut(duration: 0.18)) {
                                        if isExpanded {
                                            expandedResolvedEventIds.remove(ev.id)
                                        } else {
                                            expandedResolvedEventIds.insert(ev.id)
                                        }
                                    }
                                } label: {
                                    HStack(spacing: 4) {
                                        Text(t("✓ \(ev.resolvedCount)件解消", "✓ \(ev.resolvedCount) fixed"))
                                            .uiFont(.caption2.bold().monospacedDigit())
                                        Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                                            .uiFont(.system(size: 8, weight: .bold))
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(
                                        SemanticColors.role("successText").opacity(isExpanded ? 0.28 : 0.16),
                                        in: Capsule()
                                    )
                                    .overlay(
                                        Capsule()
                                            .stroke(
                                                SemanticColors.role("successText").opacity(isExpanded ? 0.65 : 0.0),
                                                lineWidth: 1
                                            )
                                    )
                                    .foregroundStyle(SemanticColors.role("successText"))
                                }
                                .buttonStyle(.plain)
                                .help(t("クリックして解消された対象を表示", "Click to view resolved findings"))
                                .onHover { hovering in
                                    hovering ? NSCursor.pointingHand.push() : NSCursor.pop()
                                }
                            } else if monitorScope != .commits && ["completed", "legacy"].contains(ev.phase) {
                                Text(t("指摘 \(ev.findings)件", "\(ev.findings) items"))
                                    .uiFont(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }

                        if isExpanded && ev.resolvedCount > 0 {
                            VStack(alignment: .leading, spacing: 5) {
                                if ev.resolvedFindings.isEmpty {
                                    Text(t("このコミットで解消された詳細項目は記録されていません。", "No detailed resolved items recorded for this commit."))
                                        .uiFont(.caption2)
                                        .foregroundStyle(.secondary)
                                } else {
                                    ForEach(ev.resolvedFindings) { rf in
                                        let badge = resolvedSeverityBadge(rf.severity)
                                        HStack(alignment: .top, spacing: 6) {
                                            Text(badge.label)
                                                .uiFont(.caption2.bold())
                                                .foregroundStyle(badge.color)
                                                .padding(.horizontal, 5)
                                                .padding(.vertical, 1)
                                                .background(badge.color.opacity(0.15), in: RoundedRectangle(cornerRadius: 4))
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(rf.title)
                                                    .uiFont(.caption2.weight(.medium))
                                                    .foregroundStyle(.primary)
                                                    .fixedSize(horizontal: false, vertical: true)
                                                HStack(spacing: 6) {
                                                    if !rf.file.isEmpty {
                                                        Text(rf.file)
                                                            .uiFont(.caption2.monospaced())
                                                            .foregroundStyle(.secondary)
                                                            .lineLimit(1)
                                                            .truncationMode(.middle)
                                                    }
                                                    if rf.requiresRevoke {
                                                        Text(t("🔑 キー失効要確認", "🔑 Revoke key"))
                                                            .uiFont(.caption2.weight(.semibold))
                                                            .foregroundStyle(.orange)
                                                    }
                                                }
                                            }
                                            Spacer(minLength: 0)
                                        }
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 5)
                                        .background(Color(nsColor: .textBackgroundColor).opacity(0.55), in: RoundedRectangle(cornerRadius: 6))
                                    }
                                }
                            }
                            .padding(.leading, 20)
                            .padding(.top, 2)
                            .transition(.opacity.combined(with: .move(edge: .top)))
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 5)
                    .frame(minHeight: activityRowHeight)
                    .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))
                }
            }
        }
    }

    // MARK: - Row 3 Left: Top Risk Repositories Stacked Bar (No Label Overlap, Clickable Rows)

    private var topRiskReposCard: some View {
        let topRepos = Array(
            filteredRepos
                .filter { $0.totalFindings > 0 }
                .sorted {
                    if $0.p0 != $1.p0 { return $0.p0 > $1.p0 }
                    if $0.p1 != $1.p1 { return $0.p1 > $1.p1 }
                    return $0.totalFindings > $1.totalFindings
                }
                .prefix(7)
        )
        let maxFindings = max(1, topRepos.map(\.totalFindings).max() ?? 1)
        let p0Col = Color(red: 0.92, green: 0.24, blue: 0.28)
        let p3Col = SemanticColors.role("infoText")

        return cardContainer(
            cardId: "top_risk_repos",
            title: t("優先対応リポジトリ (P0〜P3 積み上げ)", "Top Risk Repositories (Stacked P0–P3)"),
            subtitle: t("行をクリックするとそのリポジトリの監査画面へ遷移", "Click any row to open that repository"),
            badgeText: t("上位 \(topRepos.count) 件", "Top \(topRepos.count)"),
            actionTitle: t("すべて表示", "View All")
        ) {
            actions.onOpenAuditList()
        } content: {
            if topRepos.isEmpty {
                emptyState(icon: "checkmark.circle", text: t("指摘のあるリポジトリはありません", "No repositories with findings"))
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    // Legend
                    HStack(spacing: 12) {
                        legendDot(color: p0Col, label: "P0")
                        legendDot(color: .orange, label: "P1")
                        legendDot(color: .yellow, label: "P2")
                        legendDot(color: p3Col, label: "P3")
                        Spacer()
                    }

                    ForEach(topRepos) { r in
                        let short = r.name.components(separatedBy: "/").last ?? r.name
                        Button {
                            actions.onOpenRepo(r.id)
                        } label: {
                            HStack(spacing: 8) {
                                Text(short)
                                    .uiFont(.caption.weight(.medium))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                    .truncationMode(.tail)
                                    .frame(width: 150, alignment: .leading)

                                GeometryReader { geo in
                                    let w = max(1, geo.size.width)
                                    let scale = w / CGFloat(maxFindings)
                                    HStack(spacing: 1) {
                                        if r.p0 > 0 {
                                            Rectangle().fill(p0Col).frame(width: max(3, CGFloat(r.p0) * scale))
                                        }
                                        if r.p1 > 0 {
                                            Rectangle().fill(Color.orange).frame(width: max(3, CGFloat(r.p1) * scale))
                                        }
                                        if r.p2 > 0 {
                                            Rectangle().fill(Color.yellow).frame(width: max(3, CGFloat(r.p2) * scale))
                                        }
                                        if r.p3 > 0 {
                                            Rectangle().fill(p3Col).frame(width: max(3, CGFloat(r.p3) * scale))
                                        }
                                        Spacer(minLength: 0)
                                    }
                                    .frame(height: 10)
                                    .background(Color.secondary.opacity(0.12))
                                    .clipShape(Capsule())
                                }
                                .frame(height: 10)

                                HStack(spacing: 4) {
                                    Text("\(r.totalFindings)")
                                        .uiFont(.caption2.bold().monospacedDigit())
                                        .foregroundStyle(.primary)
                                        .frame(width: 26, alignment: .trailing)
                                    Text("Risk \(r.riskScore)")
                                        .uiFont(.system(size: 10, weight: .semibold).monospacedDigit())
                                        .foregroundStyle(riskColor(r.riskScore))
                                        .frame(width: 46, alignment: .trailing)
                                }
                            }
                            .padding(.vertical, 3)
                            .padding(.horizontal, 6)
                            .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .onHover { h in h ? NSCursor.pointingHand.push() : NSCursor.pop() }
                    }
                }
            }
        }
    }

    private func legendDot(color: Color, label: String) -> some View {
        HStack(spacing: 4) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(label).uiFont(.caption2).foregroundStyle(.secondary)
        }
    }

    // MARK: - Row 3 Right: 6-Domain Coverage & Gate Progress

    private struct DomainCoverageMetric: Identifiable {
        let id: String
        let label: String
        let cleanCount: Int
        let issueCount: Int
        let unscannedCount: Int
        var total: Int { max(1, cleanCount + issueCount + unscannedCount) }
        var coveredRatio: Double { Double(cleanCount + issueCount) / Double(total) }
    }

    private var coverageAndGateCard: some View {
        let domains: [(key: String, label: String)] = [
            ("Sec:", t("Secrets (秘密鍵)", "Secrets")),
            ("SCA:", t("SCA (依存脆弱性)", "SCA (Deps)")),
            ("SAST:", t("SAST (静的解析)", "SAST (Code)")),
            ("CI:", t("CI/CD (Actions)", "CI/CD")),
            ("IaC:", t("IaC (構成・Docker)", "IaC")),
            ("GH:", t("GitHub 設定", "Repo Posture")),
        ]
        let metrics: [DomainCoverageMetric] = domains.map { dom in
            var clean = 0, issues = 0, unscanned = 0
            for r in filteredRepos {
                let comp = r.coverageCompact
                if comp.contains("\(dom.key)✅") { clean += 1 }
                else if comp.contains("\(dom.key)⚠️") { issues += 1 }
                else if comp.contains("\(dom.key)⬜") { unscanned += 1 }
            }
            return DomainCoverageMetric(id: dom.key, label: dom.label, cleanCount: clean, issueCount: issues, unscannedCount: unscanned)
        }

        let gateRepos: (String) -> [ExecRepoSummary] = { gate in
            filteredRepos.filter {
                if gate == "PASS" { return $0.releaseGate != "BLOCK" && $0.releaseGate != "WARN" }
                return $0.releaseGate == gate
            }.sorted { $0.riskScore > $1.riskScore }
        }

        return cardContainer(
            cardId: "coverage_gate",
            title: t("6領域スキャンカバレッジ & リリースゲート", "6-Domain Coverage & Release Gates"),
            subtitle: t("ゲートバッジをクリックすると該当リポジトリ一覧を表示", "Click a gate pill below to see which repositories belong to it"),
            badgeText: t("\(filteredRepos.count) リポジトリ", "\(filteredRepos.count) repos"),
            actionTitle: t("ASPM 表", "ASPM Table")
        ) {
            actions.onSwitchToClassic(nil)
        } content: {
            VStack(alignment: .leading, spacing: 9) {
                // Clickable Gate Breakdown Pills
                HStack(spacing: 8) {
                    gatePillButton(gate: "BLOCK", icon: "🔴", label: t("BLOCK (P0残存)", "BLOCK"), count: blockCount, color: Color(red: 0.92, green: 0.24, blue: 0.28))
                    gatePillButton(gate: "WARN", icon: "🟡", label: t("WARN (P1残存)", "WARN"), count: warnCount, color: .orange)
                    gatePillButton(gate: "PASS", icon: "🟢", label: t("PASS (安全)", "PASS"), count: passCount, color: SemanticColors.role("successText"))
                    Spacer()
                }

                if let activeGate = selectedGateDetail {
                    let matched = gateRepos(activeGate)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(t("\(activeGate) 該当リポジトリ (\(matched.count)件) — クリックで開く", "\(activeGate) Repositories (\(matched.count)) — click to open"))
                                .uiFont(.caption2.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button(t("閉じる", "Hide")) { selectedGateDetail = nil }
                                .buttonStyle(.link)
                                .uiFont(.caption2)
                        }
                        if matched.isEmpty {
                            Text(t("該当なし", "None"))
                                .uiFont(.caption2)
                                .foregroundStyle(.tertiary)
                        } else {
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 6) {
                                    ForEach(matched) { r in
                                        let short = r.name.components(separatedBy: "/").last ?? r.name
                                        Button {
                                            actions.onOpenRepo(r.id)
                                        } label: {
                                            HStack(spacing: 4) {
                                                Text(short)
                                                    .uiFont(.caption2.weight(.medium))
                                                Text("Risk \(r.riskScore)")
                                                    .uiFont(.system(size: 10, weight: .bold).monospacedDigit())
                                                    .foregroundStyle(riskColor(r.riskScore))
                                            }
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 4)
                                            .background(Color.secondary.opacity(0.12), in: Capsule())
                                        }
                                        .buttonStyle(.plain)
                                        .onHover { h in h ? NSCursor.pointingHand.push() : NSCursor.pop() }
                                    }
                                }
                            }
                        }
                    }
                    .padding(8)
                    .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
                }

                ForEach(metrics) { m in
                    let pct = Int((m.coveredRatio * 100.0).rounded())
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(m.label)
                                .uiFont(.caption.weight(.medium))
                            Spacer()
                            Text("✅\(m.cleanCount)  ⚠️\(m.issueCount)  ⬜\(m.unscannedCount)")
                                .uiFont(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                            Text("\(pct)%")
                                .uiFont(.caption2.bold().monospacedDigit())
                                .frame(width: 34, alignment: .trailing)
                        }
                        GeometryReader { geo in
                            let w = max(1, geo.size.width)
                            let cleanW = w * CGFloat(m.cleanCount) / CGFloat(m.total)
                            let issueW = w * CGFloat(m.issueCount) / CGFloat(m.total)
                            HStack(spacing: 1) {
                                if cleanW > 0 {
                                    Rectangle().fill(SemanticColors.role("successText").opacity(0.85)).frame(width: cleanW)
                                }
                                if issueW > 0 {
                                    Rectangle().fill(Color.orange.opacity(0.85)).frame(width: issueW)
                                }
                                Spacer(minLength: 0)
                            }
                            .frame(height: 6)
                            .background(Color.secondary.opacity(0.18))
                            .clipShape(Capsule())
                        }
                        .frame(height: 6)
                    }
                }
            }
        }
    }

    private func gatePillButton(gate: String, icon: String, label: String, count: Int, color: Color) -> some View {
        let isSelected = selectedGateDetail == gate
        return Button {
            withAnimation(.easeInOut(duration: 0.15)) {
                selectedGateDetail = isSelected ? nil : gate
            }
        } label: {
            HStack(spacing: 4) {
                Text(icon).uiFont(.caption2)
                Text(label).uiFont(.caption2.weight(.semibold))
                Text("\(count)")
                    .uiFont(.caption2.bold().monospacedDigit())
                    .foregroundStyle(color)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(
                isSelected ? color.opacity(0.22) : Color.secondary.opacity(0.09),
                in: Capsule()
            )
            .overlay(
                Capsule().stroke(isSelected ? color.opacity(0.6) : Color.clear, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .onHover { h in h ? NSCursor.pointingHand.push() : NSCursor.pop() }
    }

    // MARK: - Row 4 Left: Time-Series Trend Chart (Swift Charts)

    private var trendChartCard: some View {
        let now = Date()
        let windowStart = now.addingTimeInterval(-selectedRangeDays * 86400)
        let sortedHist = snapshot.history.sorted { $0.date < $1.date }
        var pts = sortedHist.filter { $0.date >= windowStart }
        if let prior = sortedHist.last(where: { $0.date < windowStart }) {
            pts.insert(
                ExecHistoryPoint(
                    id: "anchor-\(prior.id)",
                    date: windowStart,
                    orgRiskScore: prior.orgRiskScore,
                    orgP0: prior.orgP0,
                    orgP1: prior.orgP1,
                    newCount: 0,
                    resolvedCount: 0
                ),
                at: 0
            )
        }
        if !snapshot.repos.isEmpty {
            pts.append(
                ExecHistoryPoint(
                    id: "live-now",
                    date: now,
                    orgRiskScore: orgAvgRiskScore,
                    orgP0: orgP0Total,
                    orgP1: orgP1Total,
                    newCount: 0,
                    resolvedCount: 0
                )
            )
        }

        let isRiskMode = selectedChartMode == "risk_score"
        let trendSubtitle = isSingleRepoSelected
            ? t("全リポジトリ推移（All repos）・期間を切り替えて確認", "All repositories trend — switch period below")
            : t("表示期間を切り替えて推移を確認", "Switch time window below to inspect trend")
        let trendBadgePrefix = isSingleRepoSelected ? t("全リポジトリ · ", "All repos · ") : ""

        return cardContainer(
            cardId: "trend_chart",
            title: isRiskMode ? t("平均リスクスコア推移", "Average Risk Score Trend") : t("P0 / P1 指摘件数推移", "P0 / P1 Findings Trend"),
            subtitle: trendSubtitle,
            badgeText: isRiskMode ? "\(trendBadgePrefix)Risk \(orgAvgRiskScore)/100" : "\(trendBadgePrefix)P0:\(orgP0Total) · P1:\(orgP1Total)",
            actionTitle: isRiskMode ? t("P0/P1 件数へ", "Show P0/P1") : t("リスクスコアへ", "Show Risk")
        ) {
            selectedChartMode = isRiskMode ? "p0p1_count" : "risk_score"
        } content: {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 3) {
                    Text(t("期間:", "Period:"))
                        .uiFont(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    ForEach(Self.rangeOptions, id: \.id) { opt in
                        let active = selectedRangeRaw == opt.id
                        Button {
                            selectedRangeRaw = opt.id
                        } label: {
                            Text(english ? opt.en : opt.ja)
                                .uiFont(.system(size: 10, weight: active ? .bold : .medium))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2.5)
                                .background(
                                    active ? Color.accentColor.opacity(0.22) : Color.secondary.opacity(0.08),
                                    in: RoundedRectangle(cornerRadius: 5)
                                )
                                .foregroundStyle(active ? Color.accentColor : Color.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                    Spacer(minLength: 0)
                }

                if pts.count < 2 {
                    emptyState(icon: "chart.xyaxis.line", text: t("スキャン履歴が2点以上になると推移グラフが表示されます", "Trend appears after 2+ snapshots"))
                } else if isRiskMode {
                    Chart(pts) { pt in
                        AreaMark(
                            x: .value("Date", pt.date),
                            y: .value("Risk", pt.orgRiskScore)
                        )
                        .foregroundStyle(
                            LinearGradient(
                                colors: [riskColor(orgAvgRiskScore).opacity(0.28), riskColor(orgAvgRiskScore).opacity(0.02)],
                                startPoint: .top,
                                endPoint: .bottom
                            )
                        )
                        LineMark(
                            x: .value("Date", pt.date),
                            y: .value("Risk", pt.orgRiskScore)
                        )
                        .foregroundStyle(riskColor(orgAvgRiskScore))
                        .lineStyle(StrokeStyle(lineWidth: 2.2))
                    }
                    .chartXScale(domain: windowStart...now)
                    .chartYScale(domain: 0...100)
                    .frame(height: 150)
                } else {
                    Chart {
                        ForEach(pts) { pt in
                            LineMark(
                                x: .value("Date", pt.date),
                                y: .value("Count", pt.orgP1),
                                series: .value("Tier", "P1")
                            )
                            .foregroundStyle(Color.orange)
                            .lineStyle(StrokeStyle(lineWidth: 2))

                            LineMark(
                                x: .value("Date", pt.date),
                                y: .value("Count", pt.orgP0),
                                series: .value("Tier", "P0")
                            )
                            .foregroundStyle(Color(red: 0.92, green: 0.24, blue: 0.28))
                            .lineStyle(StrokeStyle(lineWidth: 2.2))
                        }
                    }
                    .chartXScale(domain: windowStart...now)
                    .frame(height: 150)
                }
            }
        }
    }

    // MARK: - Row 4 Right: Remediation & Threat Summary

    private var remediationAndThreatCard: some View {
        return cardContainer(
            cardId: "remediation_threat",
            title: t("修正依頼・キー失効・脅威フィード", "Remediation, Keys & Threat Intel"),
            subtitle: t("チームへの修正依頼進捗と外部脅威との照合状況", "Tracking team fixes, secret revocations & live threats"),
            badgeText: snapshot.threatMatchedCount > 0
                ? t("全体 脅威一致 \(snapshot.threatMatchedCount)件", "All Repos · \(snapshot.threatMatchedCount) threats")
                : t("全体 脅威一致 0件", "All Repos · 0 threats"),
            actionTitle: t("トラッカーを開く", "Open Tracker")
        ) {
            actions.onOpenRemediationTracker()
        } content: {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    miniStatTile(
                        label: t("対応待ち", "Requested"),
                        value: "\(scopedRequestedCount)",
                        color: SemanticColors.role("infoText")
                    )
                    miniStatTile(
                        label: t("3日以上経過", "Overdue 3d+"),
                        value: "\(scopedOverdueCount)",
                        color: scopedOverdueCount > 0 ? .orange : .secondary
                    )
                    miniStatTile(
                        label: t("修正確認済", "Verified Fixed"),
                        value: "\(scopedResolvedCount)",
                        color: SemanticColors.role("successText")
                    )
                }

                Divider()

                HStack(spacing: 10) {
                    Image(systemName: "key.radiowaves.forward.fill")
                        .foregroundStyle(scopedPendingRevocationsCount > 0 ? Color(red: 0.92, green: 0.24, blue: 0.28) : SemanticColors.role("successText"))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(t("シークレット失効確認", "Secret Revocation Tracker"))
                            .uiFont(.caption.weight(.semibold))
                        Text(t("未確認: \(scopedPendingRevocationsCount) 件 · 失効確認済: \(scopedConfirmedRevocationsCount) 件",
                               "Pending: \(scopedPendingRevocationsCount) · Confirmed: \(scopedConfirmedRevocationsCount)"))
                            .uiFont(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }

                HStack(spacing: 10) {
                    Image(systemName: "bolt.shield.fill")
                        .foregroundStyle(snapshot.threatMatchedCount > 0 ? .orange : SemanticColors.role("successText"))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(t("ライブ脅威インテリジェンス（全体・CISA KEV / GHSA）", "Live Threat Intel (All Repos · CISA KEV / GHSA)"))
                            .uiFont(.caption.weight(.semibold))
                        Text(t("自社スタック該当（全体）: \(snapshot.threatMatchedCount) 件 / 全 \(snapshot.threatTotalCount) 件",
                               "Matched stack (All repos): \(snapshot.threatMatchedCount) / \(snapshot.threatTotalCount)"))
                            .uiFont(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(t("詳細表示", "Details")) {
                        actions.onSwitchToClassic("threat")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
    }

    private func miniStatTile(label: String, value: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .uiFont(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .uiFont(.headline.bold().monospacedDigit())
                .foregroundStyle(color)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(color.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Shared Card Container & Helpers

    private func cardContainer<Content: View>(
        cardId: String,
        title: String,
        subtitle: String,
        badgeText: String,
        actionTitle: String,
        action: @escaping () -> Void,
        @ViewBuilder content: () -> Content
    ) -> some View {
        let isDragging = draggingBlockId == cardId
        let isTargeted = dropTargetBlockId == cardId && draggingBlockId != nil && draggingBlockId != cardId
        return VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 8) {
                DragGripHandle(helpText: t("ドラッグして配置を変更", "Drag to reorder"))
                    .padding(.top, 2)
                    .onDrag { makeBlockDragProvider(for: cardId) }
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(title)
                            .uiFont(.subheadline.bold())
                        Text(badgeText)
                            .uiFont(.caption2.weight(.semibold).monospacedDigit())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.14), in: Capsule())
                            .foregroundStyle(.secondary)
                    }
                    Text(subtitle)
                        .uiFont(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 4)
                Button(actionTitle, action: action)
                    .buttonStyle(.link)
                    .uiFont(.caption)
            }
            content()
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(
                    isTargeted ? Color.accentColor.opacity(0.85) : Color.secondary.opacity(0.28),
                    lineWidth: isTargeted ? 2 : 1
                )
        )
        .opacity(isDragging ? 0.45 : 1.0)
        .onDrop(
            of: [.plainText],
            delegate: DashboardReorderDropDelegate(
                itemId: cardId,
                allowedIds: Self.defaultBlockOrder,
                draggingId: $draggingBlockId,
                dropTargetId: $dropTargetBlockId,
                getOrder: { orderedBlockIds },
                setOrder: { newOrder in
                    blockOrderRaw = newOrder.joined(separator: ",")
                }
            )
        )
    }

    private func emptyState(icon: String, text: String) -> some View {
        VStack(spacing: 6) {
            Image(systemName: icon)
                .uiFont(.title3)
                .foregroundStyle(.tertiary)
            Text(text)
                .uiFont(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, minHeight: 120)
    }

    private func resolvedSeverityBadge(_ severity: String) -> (label: String, color: Color) {
        switch severity.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "critical", "p0":
            return ("P0", Color(red: 0.92, green: 0.24, blue: 0.28))
        case "high", "p1":
            return ("P1", .orange)
        case "medium", "p2":
            return ("P2", .yellow)
        default:
            return ("P3", SemanticColors.role("infoText"))
        }
    }

    private func riskColor(_ score: Int) -> Color {
        switch score {
        case 80...: return Color(red: 0.92, green: 0.24, blue: 0.28)
        case 50..<80: return .orange
        case 20..<50: return .yellow
        default: return SemanticColors.role("successText")
        }
    }
}

// MARK: - Drag Handle & Reorder Drop Delegate

private struct DragGripHandle: View {
    let helpText: String
    @State private var isHovering = false
    @State private var pushedCursor = false

    var body: some View {
        HStack(spacing: 2.5) {
            dotColumn
            dotColumn
        }
        .foregroundStyle(isHovering ? AnyShapeStyle(.secondary) : AnyShapeStyle(.tertiary))
        .frame(width: 16, height: 18)
        .contentShape(Rectangle())
        .help(helpText)
        .onHover { hovering in
            isHovering = hovering
            if hovering && !pushedCursor {
                NSCursor.openHand.push()
                pushedCursor = true
            } else if !hovering && pushedCursor {
                NSCursor.pop()
                pushedCursor = false
            }
        }
        .onDisappear {
            if pushedCursor {
                NSCursor.pop()
                pushedCursor = false
            }
        }
    }

    private var dotColumn: some View {
        VStack(spacing: 2.5) {
            Circle().frame(width: 2.5, height: 2.5)
            Circle().frame(width: 2.5, height: 2.5)
            Circle().frame(width: 2.5, height: 2.5)
        }
    }
}

private struct DashboardReorderDropDelegate: DropDelegate {
    let itemId: String
    let allowedIds: [String]
    @Binding var draggingId: String?
    @Binding var dropTargetId: String?
    let getOrder: () -> [String]
    let setOrder: ([String]) -> Void

    func validateDrop(info: DropInfo) -> Bool {
        guard let source = draggingId else { return false }
        return allowedIds.contains(source)
    }

    func dropEntered(info: DropInfo) {
        guard let source = draggingId, allowedIds.contains(source), source != itemId else { return }
        dropTargetId = itemId
        var current = getOrder()
        guard let fromIndex = current.firstIndex(of: source),
              let toIndex = current.firstIndex(of: itemId),
              fromIndex != toIndex else { return }
        withAnimation(.spring(response: 0.25, dampingFraction: 0.85)) {
            let moved = current.remove(at: fromIndex)
            current.insert(moved, at: toIndex)
            setOrder(current)
        }
    }

    func dropUpdated(info: DropInfo) -> DropProposal? {
        guard let source = draggingId, allowedIds.contains(source) else {
            return DropProposal(operation: .cancel)
        }
        return DropProposal(operation: .move)
    }

    func dropExited(info: DropInfo) {
        if dropTargetId == itemId {
            dropTargetId = nil
        }
    }

    func performDrop(info: DropInfo) -> Bool {
        draggingId = nil
        dropTargetId = nil
        return true
    }
}

private final class DragSessionCleanupToken: NSObject {
    private static var assocKey: UInt8 = 0
    private let onEnd: @MainActor @Sendable () -> Void

    private init(onEnd: @escaping @MainActor @Sendable () -> Void) {
        self.onEnd = onEnd
    }

    deinit {
        let handler = onEnd
        Task { @MainActor in
            handler()
        }
    }

    static func attach(to provider: NSItemProvider, onEnd: @escaping @MainActor @Sendable () -> Void) {
        let token = DragSessionCleanupToken(onEnd: onEnd)
        objc_setAssociatedObject(provider, &assocKey, token, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
    }
}
