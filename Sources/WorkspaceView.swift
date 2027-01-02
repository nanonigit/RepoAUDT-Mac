import AppKit
import PDFKit
import SwiftUI
import WebKit

struct WorkspaceRepository: Decodable, Identifiable {
    let id: String
    let name: String
    let url: String
    let commit: String
    let description: String
    let findings: Int
    let severity: String
    let updatedAt: String?
    let analyzedAt: String?
}

enum RepositorySortOrder: String, CaseIterable, Identifiable {
    case defaultOrder
    case riskScoreDesc
    case nameAsc
    case nameDesc
    case updatedDesc
    case findingsDesc
    case severityDesc

    var id: String { rawValue }

    func title(english: Bool) -> String {
        switch self {
        case .defaultOrder: return english ? "Default order" : "保存順"
        case .riskScoreDesc: return english ? "Highest risk score" : "リスクスコアが高い順"
        case .nameAsc: return english ? "Name (A–Z)" : "名前順 (A → Z)"
        case .nameDesc: return english ? "Name (Z–A)" : "名前順 (Z → A)"
        case .updatedDesc: return english ? "Recently updated" : "変更・更新が新しい順"
        case .findingsDesc: return english ? "Most findings" : "指摘件数が多い順"
        case .severityDesc: return english ? "Highest severity" : "重要度が高い順"
        }
    }

    func shortTitle(english: Bool) -> String {
        switch self {
        case .defaultOrder: return english ? "Saved" : "保存順"
        case .riskScoreDesc: return english ? "Risk" : "リスク順"
        case .nameAsc: return "A→Z"
        case .nameDesc: return "Z→A"
        case .updatedDesc: return english ? "Updated" : "更新順"
        case .findingsDesc: return english ? "Count" : "件数順"
        case .severityDesc: return english ? "Severity" : "重要度順"
        }
    }
}

enum DashboardSortOrder: String, CaseIterable, Identifiable {
    case severityDesc
    case severityAsc
    case analyzedDesc
    case analyzedAsc
    case byRepository
    case nameAsc
    case nameDesc

    var id: String { rawValue }

    func title(english: Bool) -> String {
        switch self {
        case .severityDesc: return english ? "Highest risk first" : "危険度の高い順"
        case .severityAsc: return english ? "Lowest risk first" : "安全な順（危険度が低い順）"
        case .analyzedDesc: return english ? "Analyzed (newest)" : "解析日時が新しい順"
        case .analyzedAsc: return english ? "Analyzed (oldest)" : "解析日時が古い順"
        case .byRepository: return english ? "By repository" : "リポジトリごと"
        case .nameAsc: return english ? "Name (A–Z)" : "名前順 (A → Z)"
        case .nameDesc: return english ? "Name (Z–A)" : "名前順 (Z → A)"
        }
    }
}

struct WorkspaceSnapshot: Decodable {
    let repositories: [WorkspaceRepository]
    let selectedID: String?
    let page: String?
}

enum WorkspacePage: String, CaseIterable, Identifiable {
    case dashboard, tasks, news, audit, chat, architecture, sequence, ai, mcp, system

    var id: String { rawValue }
    var command: String {
        switch self {
        case .dashboard, .audit: return "coderabbit"
        case .chat: return "chat"
        case .architecture: return "arch"
        case .sequence: return "seq"
        case .tasks, .news, .ai, .mcp, .system: return ""
        }
    }
    var symbol: String {
        switch self {
        case .news: return "newspaper"
        case .dashboard: return "square.grid.2x2"
        case .tasks: return "checklist"
        case .audit: return "checkmark.shield"
        case .chat: return "bubble.left.and.bubble.right"
        case .architecture: return "square.3.layers.3d"
        case .sequence: return "point.3.connected.trianglepath.dotted"
        case .ai: return "brain"
        case .mcp: return "point.3.filled.connected.trianglepath.dotted"
        case .system: return "wrench.and.screwdriver"
        }
    }
    func title(english: Bool) -> String {
        switch self {
        case .news: return english ? "Security News" : "セキュリティ情報"
        case .dashboard: return english ? "Dashboard" : "ダッシュボード"
        case .tasks: return english ? "Task Board" : "タスク管理"
        case .audit: return english ? "Audit results" : "監査結果"
        case .chat: return english ? "Chat" : "チャット"
        case .architecture: return english ? "Architecture & Flows" : "構成・フロー"
        case .sequence: return english ? "Execution flows" : "実行フロー"
        case .ai: return english ? "AI connections" : "AI 接続"
        case .mcp: return "MCP"
        case .system: return english ? "System & Update" : "実行環境・更新"
        }
    }
}

struct MainContentView: View {
    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @ObservedObject var backend = BackendServerManager.shared
    @ObservedObject var coordinator: WebViewCoordinator
    @AppStorage("workspaceLanguage") private var language = "ja"
    @AppStorage("repositorySortOrder") private var sortOrderRaw = RepositorySortOrder.defaultOrder.rawValue
    @AppStorage("dashboardSortOrder") private var dashboardSortOrderRaw = DashboardSortOrder.severityDesc.rawValue
    @AppStorage("dashboardPageSize") private var dashboardPageSize = 10
    @AppStorage("repositoriesSectionExpanded") private var repositoriesExpanded = true
    @State private var selection: Set<String> = [WorkspacePage.dashboard.rawValue]
    @State private var query = ""
    @State private var dashboardPageIndex = 0
    @State private var busyRepoIDs: Set<String> = []
    @State private var reposPendingDeletion: [WorkspaceRepository] = []
    @State private var repoActionError: String?
    @State private var checkingAppUpdate = false
    @State private var applyingAppUpdate = false
    @State private var appUpdatePrompt: AppUpdateInfo?
    @State private var appUpdateStatusMessage: String?
    @State private var showingAuditLog = false
    @State private var refreshingList = false
    @State private var listRefreshNote = ""
    @State private var syncProgress: SyncProgressInfo?
    @State private var lastCompletedSyncAt: String?
    @State private var didInitializeLaunchPage = false
    @State private var triggerSidebarAppUpdate = false
    @State private var focusRuntimeScanners = false
    @State private var highlightRuntimeToolId: String? = nil
    @State private var drilldownCauseFilter = "ALL"
    @State private var recoveryRunning = false
    @State private var recoveryCurrentRepo = ""
    @State private var recoveryCompleted = 0
    @State private var recoverySucceeded = 0
    @State private var recoveryFailed = 0
    @State private var recoveryRemaining = 0
    @State private var recoveryTotal = 0
    @State private var recoveryLastDiff: RecoveryDiffSummary? = nil
    @State private var recoveryStatusMessage = ""
    @State private var externalReviewTarget: DrilldownFindingItem? = nil
    @State private var externalReviewStatus = "verified"
    @State private var externalReviewReviewer = ""
    @State private var externalReviewEvidence = ""
    @State private var scannerErrorDetailItemID: String? = nil
    @State private var githubPermInfoItemID: String? = nil
    @State private var headerCommit = ""
    @State private var lastUpdateCheckLabel = ""
    @State private var githubConnectionIssue: String?
    @State private var githubConnectionGuide: String?
    @State private var checkingGithubHealth = false
    @State private var copyingHighRiskReport = false
    @State private var highRiskCopyStatus: String?
    @State private var monitorEnabled = true
    @State private var monitorIntervalSec = 900
    @State private var aspmRepos: [AspmRepoItem] = []
    @State private var aspmHistory: [AspmHistoryPoint] = []
    @State private var drilldownFilter: DashboardDrilldownFilter?
    @State private var reverifyingTier: String? = nil
    @State private var drilldownItems: [DrilldownFindingItem] = []
    @State private var loadingDrilldown = false
    @State private var drilldownGrouped = true
    @State private var drilldownRequestFilter = "all"
    @State private var drilldownSortNewest = false
    @State private var expandedDrilldownGroups: Set<String> = []
    @State private var expandedDrilldownItemIDs: Set<String> = []
    @State private var findingSnippetCache: [String: FindingSnippetState] = [:]
    @State private var drilldownCopyNotice: String?
    @State private var remediationRequests: [String: RemediationRequestRecord] = [:]
    @State private var pendingUnmarkItems: [DrilldownFindingItem] = []
    @State private var lastUnmarkedRecords: [RemediationRequestRecord] = []
    @State private var undoUnmarkToken: UUID = UUID()
    @State private var remediationRequestedCount = 0
    @State private var remediationResolvedCount = 0
    @State private var remediationOverdue3dCount = 0
    @State private var creatingIssueGroupID: String?
    @State private var showRemediationTrackerSheet = false
    @State private var showAddRepoSheet = false
    @State private var addRepoInput = ""
    @State private var addingRepo = false
    @State private var addRepoError: String?
    @State private var crossCheckTarget: DrilldownFindingItem?
    @State private var riskGuideGroupID: String?
    @State private var riskGuideItemID: String?
    @State private var crossCheckLoading = false
    @State private var crossCheckResult: CrossCheckResponse?
    @State private var crossCheckError: String?
    @State private var threatFeedItems: [ThreatFeedItem] = []
    @State private var threatFeedMatchedCount = 0
    @State private var threatFeedUnaffectedCount = 0
    @State private var threatFeedScannedRepos = 0
    @State private var threatFeedFetchedAt = ""
    @State private var threatFeedStackSummary = ""
    @State private var threatFeedStacks: [(name: String, repos: [(id: String, repo: String)])] = []
    @State private var selectedStackPopover: String? = nil
    @State private var threatFeedSourceWarnings: [String] = []
    @State private var vulnDbOsvEpssAt = ""
    @State private var vulnDbFeedAt = ""
    @State private var vulnDbFeedCached = false
    @State private var vulnDbTrivyAt = ""
    @State private var engineToolVersions: [String: String] = [:]
    @State private var engineFindingCounts: [String: [String: Int]] = [:]
    @State private var engineEolDbAt = ""
    @State private var selectedEngineInfoId: String? = nil
    @State private var showDastSheet = false
    @State private var dastUrlInput = ""
    @State private var dastAuthorized = false
    @State private var dastScanning = false
    @State private var dastError = ""
    @State private var dastScannedAt = ""
    @State private var dastTargets: [String] = []
    @State private var dastTargetCount = 0
    @State private var dastScannedCount = 0
    @State private var dastEditingUrl: String? = nil
    @State private var dastEditDraft = ""
    @State private var dastJobProgress: Double = 0
    @State private var dastJobElapsed = 0
    @State private var dastJobEta = 0
    @State private var dastJobCompleted = 0
    @State private var dastJobTotal = 0
    @State private var dastJobTarget = ""
    @State private var dastJobStage = ""
    @State private var dastResults: [[String: String]] = []
    @State private var showCodeqlSheet = false
    @State private var codeqlSelectedRepoId = ""
    @State private var codeqlSelectedRepoIds: [String] = []
    @State private var codeqlRepoSearch = ""
    @State private var codeqlScanning = false
    @State private var codeqlError = ""
    @State private var codeqlScannedAt = ""
    @State private var codeqlScannedCount = 0
    @State private var codeqlScannedRepos: [String] = []
    @State private var codeqlJobProgress: Double = 0
    @State private var codeqlJobElapsed = 0
    @State private var codeqlJobEta = 0
    @State private var codeqlJobCompleted = 0
    @State private var codeqlJobTotal = 0
    @State private var codeqlJobTarget = ""
    @State private var codeqlJobStage = ""
    @State private var codeqlResults: [[String: String]] = []
    @State private var engineAiSummary = ""
    @State private var engineYaraRuleCount = 5
    @State private var owaspActiveVersion = "2025"
    @State private var owaspCheckedAt = ""
    @State private var owaspUpdateAvailable = false
    @State private var owaspUpstreamVersion = "2025"
    @State private var engineYaraUpdatedAt = ""
    @State private var updatingAuditTarget: String? = nil
    @State private var auditDbUpdateNotice = ""
    @State private var loadingThreatFeed = false
    @State private var threatFeedShowAll = false
    @AppStorage("threatFeedPageSize") private var threatFeedPageSize = 5
    @State private var threatFeedPageIndex = 0
    @State private var showRiskTrendReasons = false
    @AppStorage("showDetailedTrendChart") private var showDetailedTrendChart = false
    @AppStorage("riskTrendChartMode") private var riskTrendChartMode = "p0p1_count"
    @AppStorage("riskTrendRange") private var riskTrendRangeRaw = "1d"
    @AppStorage("dashboardLayoutStyle") private var dashboardLayoutStyle = "executive"
    @AppStorage(UIFontScale.storageKey) private var uiFontScale: Double = UIFontScale.defaultScale
    @State private var showFontScalePopover = false
    @State private var simpleActionableFindings: [SimpleActionFinding] = []
    @State private var showAspmLegend = false
    @AppStorage("dashboardSectionOrder") private var dashboardSectionOrderRaw = "kpi,details"
    @AppStorage("dashboardDetailTab") private var dashboardDetailTab = "remediation"
    @AppStorage("revocationCardCollapsed") private var revocationCardCollapsed = false
    @AppStorage("monitorUpdatesCardCollapsed") private var monitorUpdatesCardCollapsed = false
    @AppStorage("remediationTrackerCardCollapsed") private var remediationTrackerCardCollapsed = true
    @AppStorage("remediationTrackerPageSize") private var remediationTrackerPageSize = 5
    @State private var remediationTrackerPageIndex = 0
    @State private var remediationTrackerTab = "pending"
    @State private var remediationTrackerTierFilter = "ALL"
    @State private var remediationTrackerStatusTab = "pending"
    @State private var expandedTrackerIds: Set<String> = []
    @State private var drilldownSubTierFilter = "ALL"
    // Native SwiftUI single-repository audit view state
    @State private var repoAuditItems: [DrilldownFindingItem] = []
    @State private var repoAuditLoadedId: String = ""
    @State private var repoAuditLoading = false
    @State private var repoAuditTierFilter = "ALL"
    @State private var repoAuditRequestFilter = "all"
    @State private var repoAuditGrouped = true
    @State private var repoAuditSearch = ""
    @State private var repoAuditRescanning = false
    @State private var expandedRepoAuditGroups: Set<String> = []
    @State private var expandedRepoAuditItemIDs: Set<String> = []
    @State private var detailedAuditRepositoryID: String?
    @State private var repoAuditReturnToDashboard = false
    @AppStorage("dashboardCollapsedSections") private var dashboardCollapsedSectionsRaw = ""
    @State private var advisoryGeneration = 0
    @State private var monitorChecking = false
    @State private var monitorReauditing = false
    private var monitorProgressLabel: String {
        let phase = monitorReauditing
            ? (english ? "Re-auditing" : "再監査中")
            : (english ? "Checking updates" : "更新確認中")
        return "\(phase) \(monitorCheckCurrent)/\(monitorCheckTotal)"
    }
    @State private var monitorCheckCurrent = 0
    @State private var monitorCheckTotal = 0
    @State private var monitorCheckRepo = ""
    @State private var monitorLastCheckTime = ""
    @State private var monitorSummary = ""
    @State private var monitorLaunchdInstalled = false
    @State private var seenMonitorUpdateKeys: Set<String> = []
    @State private var monitorScope: MonitorScope = .all
    @State private var observedHeads: [String: String] = [:]
    @State private var monitorUpdates: [MonitorUpdateEvent] = []
    @State private var showNotificationSettingsSheet = false
    @State private var showClientReportStudio = false
    @State private var clientReportStudioInitialRepo: String = ""
    @State private var tierDeltaSheetContext: TierDeltaContext? = nil
    @State private var tierDeltaNewItems: [DrilldownFindingItem] = []
    @State private var tierDeltaLoadingNew = false
    @State private var notifMacosEnabled = true
    @State private var notifGoogleChatWebhookInput = ""
    @State private var notifGoogleChatConfigured = false
    @State private var notifGoogleChatMasked = ""
    @State private var notifEventNewP0 = true
    @State private var notifEventNewP1 = true
    @State private var notifEventResolved = true
    @State private var notifEventNewCommit = true
    @State private var notifSaving = false
    @State private var notifTestingChannel: String? = nil
    @State private var notifStatusMessage = ""
    @State private var notifStatusIsError = false
    @AppStorage("monitorPageSize") private var monitorPageSize = 10
    @State private var monitorPageIndex = 0
    @State private var revocationChecks: [SecretRevocationItem] = []
    @State private var checkingRevocationKey: String?
    @State private var copiedRevocationKey: String?

    private struct ResolvedFindingSummary: Identifiable {
        let id = UUID()
        let title: String
        let file: String
        let severity: String
        let requiresRevoke: Bool
    }

    private struct SecretRevocationItem: Identifiable {
        let id: String
        let repo: String
        let title: String
        let file: String
        let severity: String
        let newCommit: String
        let resolvedAt: String
        let revokedConfirmed: Bool
        let confirmedAt: String?
        let historyStatus: String
        let historyCommitCount: Int
        let liveCheckStatus: String
        let liveCheckMessage: String
    }

    private struct MonitorUpdateEvent: Identifiable, MonitorRecord {
        let blocked: Bool
        let remaining: Int
        let revision: String
        let failedAt: String
        let id: String
        let repo: String
        let oldCommit: String
        let newCommit: String
        let findings: Int
        let resolvedCount: Int
        let resolvedHighCount: Int
        let newCount: Int
        let detectedAt: String
        let committedAt: String
        let completedAt: String
        let phase: String
        let failure: [String: Any]
        let partial: Bool
        let resolvedFindings: [ResolvedFindingSummary]
    }

    private struct SyncProgressInfo {
        let status: String
        let total: Int
        let completed: Int
        let currentRepo: String
        let currentStage: String
        let etaSeconds: Int?
        let logs: [String]
    }

    private struct AppUpdateInfo {
        let localCommit: String
        let remoteCommit: String
        let behindCount: Int
        let latestMessage: String
        let dirty: Bool
    }

    private var hasSelectedRepository: Bool {
        selection.contains(where: { $0.hasPrefix("repo:") })
    }
    private var selectedRepositoryID: String? {
        selection.first(where: { $0.hasPrefix("repo:") }).map { String($0.dropFirst(5)) }
    }
    private var selectedRepository: WorkspaceRepository? {
        guard let id = selectedRepositoryID else { return nil }
        return coordinator.repositories.first(where: { $0.id == id })
    }
    private var nativePage: Bool {
        if page == .audit, let id = selectedRepositoryID, detailedAuditRepositoryID == id {
            return false
        }
        return [.dashboard, .tasks, .news, .audit, .ai, .mcp, .system].contains(page)
    }
    private var english: Bool { language == "en" }
    private var page: WorkspacePage { coordinator.page }
    private var sortOrder: RepositorySortOrder {
        RepositorySortOrder(rawValue: sortOrderRaw) ?? .defaultOrder
    }
    private var dashboardSortOrder: DashboardSortOrder {
        DashboardSortOrder(rawValue: dashboardSortOrderRaw) ?? .severityDesc
    }
    private var repositories: [WorkspaceRepository] {
        let filtered = coordinator.repositories.filter {
            query.isEmpty || $0.name.localizedCaseInsensitiveContains(query)
        }
        return sortRepositories(filtered, by: sortOrder)
    }
    private var dashboardRepositories: [WorkspaceRepository] {
        let filtered = coordinator.repositories.filter { repo in
            query.isEmpty || repo.name.localizedCaseInsensitiveContains(query)
        }
        return sortDashboardRepositories(filtered, by: dashboardSortOrder)
    }
    private var dashboardPageCount: Int {
        let size = max(10, dashboardPageSize)
        return max(1, Int(ceil(Double(dashboardRepositories.count) / Double(size))))
    }
    private var pagedDashboardRepositories: [WorkspaceRepository] {
        let items = dashboardRepositories
        let size = max(10, dashboardPageSize)
        let safePage = min(max(0, dashboardPageIndex), max(0, dashboardPageCount - 1))
        let start = safePage * size
        guard start < items.count else { return [] }
        let end = min(items.count, start + size)
        return Array(items[start..<end])
    }

    private func compareReposByRiskPriority(_ lhs: WorkspaceRepository, _ rhs: WorkspaceRepository) -> Bool {
        let la = aspmRepos.first(where: { $0.id == lhs.id || $0.repo == lhs.name })
        let ra = aspmRepos.first(where: { $0.id == rhs.id || $0.repo == rhs.name })
        let lP0 = la?.p0 ?? 0, rP0 = ra?.p0 ?? 0
        if lP0 != rP0 { return lP0 > rP0 }
        let lP1 = la?.p1 ?? 0, rP1 = ra?.p1 ?? 0
        if lP1 != rP1 { return lP1 > rP1 }
        let lScore = la?.riskScore ?? 0, rScore = ra?.riskScore ?? 0
        if lScore != rScore { return lScore > rScore }
        let lSev = severityRank(lhs.severity), rSev = severityRank(rhs.severity)
        if lSev != rSev { return lSev > rSev }
        if lhs.findings != rhs.findings { return lhs.findings > rhs.findings }
        return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
    }

    private func sortDashboardRepositories(_ items: [WorkspaceRepository], by order: DashboardSortOrder) -> [WorkspaceRepository] {
        switch order {
        case .severityDesc:
            return items.sorted { compareReposByRiskPriority($0, $1) }
        case .severityAsc:
            return items.sorted { !compareReposByRiskPriority($0, $1) && $0.id != $1.id }
        case .analyzedDesc:
            return items.sorted {
                let lhs = normalizedTimestamp($0.analyzedAt)
                let rhs = normalizedTimestamp($1.analyzedAt)
                if lhs != rhs { return lhs > rhs }
                return $0.name.localizedStandardCompare($1.name) == .orderedAscending
            }
        case .analyzedAsc:
            return items.sorted {
                let lhs = normalizedTimestamp($0.analyzedAt)
                let rhs = normalizedTimestamp($1.analyzedAt)
                if lhs != rhs { return lhs < rhs }
                return $0.name.localizedStandardCompare($1.name) == .orderedAscending
            }
        case .byRepository:
            return items.sorted {
                let lKey = ($0.url.isEmpty ? $0.name : $0.url).lowercased()
                let rKey = ($1.url.isEmpty ? $1.name : $1.url).lowercased()
                if lKey != rKey { return lKey.localizedStandardCompare(rKey) == .orderedAscending }
                return normalizedTimestamp($0.analyzedAt) > normalizedTimestamp($1.analyzedAt)
            }
        case .nameAsc:
            return items.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        case .nameDesc:
            return items.sorted { $0.name.localizedStandardCompare($1.name) == .orderedDescending }
        }
    }

    private func sortRepositories(_ items: [WorkspaceRepository], by order: RepositorySortOrder) -> [WorkspaceRepository] {
        switch order {
        case .defaultOrder:
            return items
        case .riskScoreDesc:
            return items.sorted { compareReposByRiskPriority($0, $1) }
        case .nameAsc:
            return items.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        case .nameDesc:
            return items.sorted { $0.name.localizedStandardCompare($1.name) == .orderedDescending }
        case .updatedDesc:
            return items.sorted {
                let lhs = normalizedTimestamp($0.updatedAt)
                let rhs = normalizedTimestamp($1.updatedAt)
                if lhs != rhs { return lhs > rhs }
                return $0.name.localizedStandardCompare($1.name) == .orderedAscending
            }
        case .findingsDesc:
            return items.sorted {
                if $0.findings != $1.findings { return $0.findings > $1.findings }
                return $0.name.localizedStandardCompare($1.name) == .orderedAscending
            }
        case .severityDesc:
            return items.sorted {
                let lhs = severityRank($0.severity)
                let rhs = severityRank($1.severity)
                if lhs != rhs { return lhs > rhs }
                if $0.findings != $1.findings { return $0.findings > $1.findings }
                return $0.name.localizedStandardCompare($1.name) == .orderedAscending
            }
        }
    }

    private func severityRank(_ severity: String) -> Int {
        switch severity.lowercased() {
        case "critical": return 5
        case "high": return 4
        case "medium", "warning": return 3
        case "low": return 2
        case "info": return 1
        default: return 0
        }
    }

    private func normalizedTimestamp(_ raw: String?) -> String {
        guard let raw, !raw.isEmpty else { return "" }
        // Normalize "YYYY/MM/DD HH:MM:SS" and ISO-8601 strings to lexicographically comparable format.
        return raw.replacingOccurrences(of: "/", with: "-")
    }

    private func formattedAnalysisDate(_ raw: String?) -> String? {
        guard let raw = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return nil
        }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let isoNoFrac = ISO8601DateFormatter()
        isoNoFrac.formatOptions = [.withInternetDateTime]

        let out = DateFormatter()
        out.dateFormat = "yyyy/MM/dd HH:mm"
        out.timeZone = .current

        if let date = iso.date(from: raw) ?? isoNoFrac.date(from: raw) {
            return out.string(from: date)
        }
        let slashFmt = DateFormatter()
        slashFmt.dateFormat = "yyyy/MM/dd HH:mm:ss"
        slashFmt.timeZone = .current
        if let date = slashFmt.date(from: raw) {
            return out.string(from: date)
        }
        return String(raw.prefix(16))
    }

    private func relativeTimeLabel(_ raw: String?) -> String? {
        guard let raw = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return nil
        }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let isoNoFrac = ISO8601DateFormatter()
        isoNoFrac.formatOptions = [.withInternetDateTime]
        let slashFmt = DateFormatter()
        slashFmt.dateFormat = "yyyy/MM/dd HH:mm:ss"
        slashFmt.timeZone = .current
        guard let date = iso.date(from: raw) ?? isoNoFrac.date(from: raw) ?? slashFmt.date(from: raw) else {
            return nil
        }
        let secs = max(0, Int(Date().timeIntervalSince(date)))
        if secs < 60 {
            return english ? "just now" : "たった今"
        }
        if secs < 3600 {
            let m = secs / 60
            return english ? "\(m)m ago" : "\(m)分前"
        }
        if secs < 86400 {
            let h = secs / 3600
            return english ? "\(h)h ago" : "\(h)時間前"
        }
        let d = secs / 86400
        return english ? "\(d)d ago" : "\(d)日前"
    }

    private var securityNewsPage: some View {
        SecurityNewsView(english: english, openAudit: { (id: String) in
            detailedAuditRepositoryID = nil
            selection = Set(["repo:" + id])
        }, request: { body in
            try await requestJSON("/api/security-news", body: body)
        })
    }

    var body: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            List(selection: $selection) {
                Section(english ? "Workspace" : "ワークスペース") {
                    let visibleWorkspacePages: [WorkspacePage] = dashboardLayoutStyle == "simple"
                        ? [.dashboard, .audit, .news]
                        : [.dashboard, .tasks, .audit, .news, .chat, .architecture]
                    ForEach(visibleWorkspacePages) { item in
                        let labelTitle = (dashboardLayoutStyle == "simple" && item == .dashboard)
                            ? (english ? "Home" : "ホーム")
                            : item.title(english: english)
                        Label(labelTitle, systemImage: item.symbol)
                            .tag(item.rawValue)
                    }
                }
                if dashboardLayoutStyle != "simple" {
                    Section(english ? "System" : "システム") {
                        Label(english ? "AI connections" : "AI 接続", systemImage: "brain").tag(WorkspacePage.ai.rawValue)
                        Label("MCP", systemImage: "point.3.filled.connected.trianglepath.dotted").tag(WorkspacePage.mcp.rawValue)
                        Label(english ? "Runtime & Update" : "実行環境・更新", systemImage: "wrench.and.screwdriver").tag(WorkspacePage.system.rawValue)
                    }
                }
                Section {
                    if repositoriesExpanded {
                        let showingRepoWorkspace = [.audit, .chat, .architecture, .sequence].contains(coordinator.page)
                        ForEach(repositories) { repo in
                            let isActiveRepo = showingRepoWorkspace && coordinator.selectedRepositoryID == repo.id
                            HStack(spacing: 6) {
                                Label {
                                    Text(repo.name)
                                        .fontWeight(isActiveRepo ? .semibold : .regular)
                                } icon: {
                                    Image(systemName: isActiveRepo ? "folder.fill" : "folder")
                                }
                                .lineLimit(1)
                                Spacer(minLength: 4)
                                if busyRepoIDs.contains(repo.id) {
                                    ProgressView()
                                        .controlSize(.small)
                                } else if let aspm = aspmRepos.first(where: { $0.id == repo.id || $0.repo == repo.name }),
                                          (aspm.p0 + aspm.p1 + aspm.p2 + aspm.p3) > 0 {
                                    HStack(spacing: 3) {
                                        if aspm.p0 > 0 {
                                            sidebarTierPill(count: aspm.p0, color: SemanticColors.tierAccent("P0"), solid: true) {
                                                openDrilldown(tier: "P0", diagramId: repo.id, title: "\(repo.name) — P0")
                                            }
                                        }
                                        if aspm.p1 > 0 {
                                            sidebarTierPill(count: aspm.p1, color: SemanticColors.tierColor("P1")) {
                                                openDrilldown(tier: "P1", diagramId: repo.id, title: "\(repo.name) — P1")
                                            }
                                        }
                                        if aspm.p2 > 0 {
                                            sidebarTierPill(count: aspm.p2, color: SemanticColors.tierColor("P2").opacity(0.68)) {
                                                openDrilldown(tier: "P2", diagramId: repo.id, title: "\(repo.name) — P2")
                                            }
                                        }
                                        if aspm.p3 > 0 {
                                            sidebarTierPill(count: aspm.p3, color: SemanticColors.tierColor("P3").opacity(0.72)) {
                                                openDrilldown(tier: "P3", diagramId: repo.id, title: "\(repo.name) — P3")
                                            }
                                        }
                                    }
                                } else if repo.findings > 0 {
                                    let sevColor = SemanticColors.severityColor(repo.severity)
                                    Text("\(repo.findings)")
                                        .uiFont(.caption2.monospacedDigit().weight(.semibold))
                                        .foregroundStyle(sevColor)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(sevColor.opacity(0.18), in: Capsule())
                                }
                            }
                            .help({
                                if let aspm = aspmRepos.first(where: { $0.id == repo.id || $0.repo == repo.name }),
                                   (aspm.p0 + aspm.p1 + aspm.p2 + aspm.p3) > 0 {
                                    return "\(repo.name) — P0: \(aspm.p0) / P1: \(aspm.p1) / P2: \(aspm.p2) / P3: \(aspm.p3)"
                                }
                                return repo.findings > 0
                                    ? (english ? "\(repo.name) — \(repo.findings) findings (\(repo.severity))" : "\(repo.name) — 指摘 \(repo.findings)件（\(repo.severity)）")
                                    : repo.name
                            }())
                            .tag("repo:" + repo.id)
                            .contextMenu {
                                repositoryContextMenu(for: repo)
                            }
                        }
                    }
                } header: {
                    repositoriesSectionHeader
                }
            }
            .listStyle(.sidebar)
            .safeAreaInset(edge: .top, spacing: 0) { ProductIdentityHeader(product: .audit, japanese: !english).frame(maxWidth: .infinity, alignment: .leading) }
            .safeAreaInset(edge: .bottom) {
                if dashboardLayoutStyle == "simple" {
                    VStack(spacing: 0) {
                        Divider()
                        Button {
                            dashboardLayoutStyle = "executive"
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "slider.horizontal.3")
                                    .uiFont(.caption2)
                                Text(english ? "Switch to Standard Mode →" : "標準モードへ切替 →")
                                    .uiFont(.caption)
                                Spacer()
                            }
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 9)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                    .background(.bar)
                }
            }
            .searchable(text: $query, placement: .sidebar,
                        prompt: english ? "Find repositories" : "リポジトリを検索")
            .navigationSplitViewColumnWidth(min: 200, ideal: 280, max: 520)
        } detail: {
            VStack(spacing: 0) {
                if let progress = syncProgress, page != .dashboard {
                    compactGlobalSyncBanner(progress)
                }
                ZStack {
                Color(nsColor: .windowBackgroundColor)
                if backend.isReady, let url = URL(string: "http://127.0.0.1:\(backend.port)/index.html") {
                    PortalWebView(url: url, coordinator: coordinator, pageZoom: uiFontScale)
                        .opacity(nativePage || !coordinator.ready ? 0 : 1)
                        .allowsHitTesting(!nativePage && coordinator.ready)
                        .accessibilityHidden(nativePage || !coordinator.ready)
                }
                if !coordinator.ready {
                    loadingView
                } else if page == .tasks {
                    TaskOrchestratorView(
                        port: backend.port,
                        english: english,
                        onOpenRepo: { diagramId in
                            selection = ["repo:\(diagramId)"]
                            coordinator.page = .audit
                            coordinator.send("repository", value: diagramId)
                            coordinator.send("page", value: WorkspacePage.audit.command)
                        }
                    )
                } else if page == .news {
                    securityNewsPage
                } else if page == .dashboard {
                    dashboard
                } else if page == .audit && nativePage {
                    if let repo = selectedRepository {
                        nativeRepositoryAuditView(repo)
                    } else {
                        auditListView
                    }
                } else if page == .ai {
                    AIConnectionView(english: english, port: backend.port)
                } else if page == .mcp {
                    MCPConnectionView(english: english, port: backend.port)
                } else if page == .system {
                    SystemUpdateView(
                        english: english,
                        port: backend.port,
                        autoRunUpdate: $triggerSidebarAppUpdate,
                        focusScanners: $focusRuntimeScanners,
                        highlightToolId: $highlightRuntimeToolId
                    )
                }
                }
            }
            .navigationTitle(page.title(english: english))
            .toolbar {
                if columnVisibility == .detailOnly { ToolbarItem(placement: .navigation) { ProductIdentityHeader(product: .audit, japanese: !english, compact: true) } }
                if page != .dashboard {
                    ToolbarItem(placement: .navigation) {
                        let backToAuditList = (page == .audit && hasSelectedRepository && !repoAuditReturnToDashboard)
                        Button {
                            if backToAuditList {
                                selection = [WorkspacePage.audit.rawValue]
                            } else {
                                repoAuditReturnToDashboard = false
                                showPage(.dashboard)
                            }
                        } label: {
                            Label(
                                backToAuditList
                                    ? (english ? "Audit Results" : "監査結果一覧へ戻る")
                                    : (english ? "Dashboard" : "ダッシュボードへ戻る"),
                                systemImage: "chevron.left"
                            )
                        }
                        .help(
                            backToAuditList
                                ? (english ? "Back to Audit Results list" : "監査結果一覧へ戻る")
                                : (english ? "Back to Dashboard" : "ダッシュボードへ戻る")
                        )
                    }
                }
                ToolbarItemGroup(placement: .primaryAction) {
                    if page == .audit, let repo = selectedRepository {
                        let showingDetails = detailedAuditRepositoryID == repo.id
                        Button {
                            if showingDetails {
                                detailedAuditRepositoryID = nil
                            } else {
                                coordinator.send("repository", value: repo.id)
                                coordinator.send("page", value: WorkspacePage.audit.command)
                                detailedAuditRepositoryID = repo.id
                            }
                        } label: {
                            Label(
                                showingDetails
                                    ? (english ? "Audit summary" : "監査サマリー")
                                    : (english ? "Evidence & reports" : "根拠・報告書"),
                                systemImage: showingDetails ? "list.bullet.rectangle" : "doc.text.magnifyingglass"
                            )
                        }
                        .disabled(!coordinator.ready)
                        Button {
                            selection = [WorkspacePage.audit.rawValue]
                        } label: {
                            Label(english ? "All Repositories" : "一覧へ戻る", systemImage: "list.bullet")
                        }
                        .help(english ? "Back to saved analyses list" : "保存済みの解析一覧に戻る")
                    }
                    if !nativePage && page != .chat {
                        Button {
                            coordinator.send("details")
                        } label: {
                            Label(english ? "Details" : "詳細", systemImage: "sidebar.right")
                        }
                        .help(english ? "Show or hide details" : "詳細を表示・非表示")
                        .disabled(!coordinator.ready)
                    }
                    Button {
                        showFontScalePopover.toggle()
                    } label: {
                        HStack(spacing: 3) {
                            Text("Aa")
                                .font(.system(size: 12, weight: .semibold))
                            if !UIFontScale.isSelected(uiFontScale, preset: UIFontScale.defaultScale) {
                                Text(UIFontScale.percentLabel(for: uiFontScale))
                                    .font(.system(size: 10, weight: .medium).monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.horizontal, 4)
                    }
                    .help(
                        english
                            ? "Text size (\(UIFontScale.percentLabel(for: uiFontScale))) · ⌘+ / ⌘- / ⌘0"
                            : "文字サイズ（\(UIFontScale.percentLabel(for: uiFontScale))） · ⌘+ / ⌘- / ⌘0"
                    )
                    .popover(isPresented: $showFontScalePopover, arrowEdge: .bottom) {
                        FontScalePopoverView(english: english)
                    }
                    Picker(english ? "Language" : "言語", selection: $language) {
                        Text("日本語").tag("ja")
                        Text("English").tag("en")
                    }
                    .labelsHidden()
                    .controlSize(.small)
                    .frame(width: 94)
                    .help(english ? "Display language" : "表示言語")
                }
            }
        }
        .tint(SemanticColors.role("action"))
        .onChange(of: selection) { oldValue, newValue in
            detailedAuditRepositoryID = nil
            let added = newValue.subtracting(oldValue)
            if let pageTag = added.first(where: { WorkspacePage(rawValue: $0) != nil }),
               let next = WorkspacePage(rawValue: pageTag) {
                if newValue.count > 1 {
                    selection = [pageTag]
                }
                coordinator.page = next
                coordinator.send("page", value: next.command)
                return
            }

            let repoTags = newValue.filter { $0.hasPrefix("repo:") }
            if !repoTags.isEmpty, newValue.contains(where: { WorkspacePage(rawValue: $0) != nil }) {
                selection = repoTags
                return
            }

            if let repoTag = added.first(where: { $0.hasPrefix("repo:") }) ?? (repoTags.count == 1 ? repoTags.first : nil) {
                coordinator.page = .audit
                coordinator.send("repository", value: String(repoTag.dropFirst(5)))
                coordinator.send("page", value: WorkspacePage.audit.command)
            }
        }
        .onChange(of: coordinator.page) { _, value in
            if value != .audit || !selection.contains(where: { $0.hasPrefix("repo:") }) {
                selection = [value.rawValue]
            }
        }
        .onChange(of: dashboardPageSize) { _, _ in
            dashboardPageIndex = 0
        }
        .onChange(of: dashboardSortOrderRaw) { _, _ in
            dashboardPageIndex = 0
        }
        .onChange(of: query) { _, _ in
            dashboardPageIndex = 0
        }
        .onChange(of: language) { _, value in
            coordinator.language = value
            coordinator.send("language", value: value)
        }
        .onReceive(NotificationCenter.default.publisher(for: .repoAudtExportPdf)) { notif in
            let targetRepo = notif.userInfo?["repo"] as? String ?? ""
            let client = notif.userInfo?["client"] as? Bool ?? false
            let reportID = notif.userInfo?["report_id"] as? String
            let final = notif.userInfo?["final"] as? Bool ?? false
            Task { await exportAuditPdfReport(repo: targetRepo, client: client, reportID: reportID, final: final) }
        }
        .onAppear {
            coordinator.language = language
            if !didInitializeLaunchPage {
                didInitializeLaunchPage = true
                coordinator.page = .dashboard
                selection = [WorkspacePage.dashboard.rawValue]
            }
            Task { await refreshAspmPortfolio() }
        }
        .sheet(item: $drilldownFilter) { filter in
            let tierScopedItems = (filter.tier == nil && drilldownSubTierFilter != "ALL")
                ? drilldownItems.filter { $0.tier.uppercased() == drilldownSubTierFilter }
                : drilldownItems
            let rawFilteredItems = filteredDrilldownItems(tierScopedItems)
            let filteredItems: [DrilldownFindingItem] = drilldownSortNewest
                ? rawFilteredItems.sorted { lhs, rhs in
                    if lhs.isNew != rhs.isNew { return lhs.isNew }
                    if lhs.detectedAt != rhs.detectedAt { return lhs.detectedAt > rhs.detectedAt }
                    return lhs.indexCode < rhs.indexCode
                }
                : rawFilteredItems
            let rawGroups = groupedDrilldownItems(filteredItems)
            let groups: [DrilldownFindingGroup] = drilldownSortNewest
                ? rawGroups.sorted { lhs, rhs in
                    let lNew = lhs.items.contains(where: \.isNew)
                    let rNew = rhs.items.contains(where: \.isNew)
                    if lNew != rNew { return lNew }
                    let lMax = lhs.items.map(\.detectedAt).max() ?? ""
                    let rMax = rhs.items.map(\.detectedAt).max() ?? ""
                    if lMax != rMax { return lMax > rMax }
                    return lhs.items.count > rhs.items.count
                }
                : rawGroups
            let resolvedRecords: [RemediationRequestRecord] = remediationRequests.values
                .filter { rec in
                    guard rec.status == "resolved" else { return false }
                    if let t = filter.tier {
                        return rec.tier.uppercased() == t.uppercased()
                    }
                    return drilldownSubTierFilter == "ALL" || rec.tier.uppercased() == drilldownSubTierFilter
                }
                .sorted { lhs, rhs in
                    if !lhs.indexCode.isEmpty && !rhs.indexCode.isEmpty && lhs.indexCode != rhs.indexCode {
                        return lhs.indexCode < rhs.indexCode
                    }
                    return (lhs.resolvedAt ?? "") > (rhs.resolvedAt ?? "")
                }
            let isResolvedTab = drilldownRequestFilter == "resolved"
            VStack(alignment: .leading, spacing: 10) {
                // Row 1: Full-width title (no vertical wrap) + Re-verify + Count + Close
                HStack(spacing: 10) {
                    Text(filter.title)
                        .uiFont(.title3.bold())
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 8)
                    if let tier = filter.tier, ["P0", "P1", "P2", "P3"].contains(tier.uppercased()) {
                        let normTier = tier.uppercased()
                        let isReverifyingThis = reverifyingTier == normTier
                        Button {
                            Task { await reloadAndAnalyzeRepositories(force: true, tier: normTier) }
                        } label: {
                            if isReverifyingThis {
                                HStack(spacing: 5) {
                                    ProgressView().controlSize(.small)
                                    Text(english ? "Re-verifying \(normTier)…" : "\(normTier) 再検査中…")
                                }
                            } else {
                                Label(
                                    english ? "Re-verify \(normTier)" : "\(normTier) を再検査",
                                    systemImage: "arrow.clockwise"
                                )
                                .foregroundStyle(.primary)
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(refreshingList || !backend.isReady)
                        .help(english ? "Force re-scan all repositories that currently have \(normTier) findings to verify whether they still exist." : "現在 \(normTier) 指摘があるリポジトリを強制再スキャンし、脅威が本当に残っているか再検査します。")
                    }
                    Text(
                        isResolvedTab
                            ? (english ? "\(resolvedRecords.count) resolved" : "修正済 \(resolvedRecords.count) 件")
                            : (english ? "\(filteredItems.count) / \(drilldownItems.count)" : "\(filteredItems.count) / \(drilldownItems.count) 件")
                    )
                    .uiFont(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    Button(english ? "Close" : "閉じる") {
                        drilldownFilter = nil
                    }
                    .keyboardShortcut(.cancelAction)
                }

                // Row 2: Filters, view switcher, and copy actions
                if !drilldownItems.isEmpty || !resolvedRecords.isEmpty {
                    let unverifiableCount = tierScopedItems.filter(\.isUnverifiable).count
                    let requestPicker = Picker("", selection: $drilldownRequestFilter) {
                        Text(english ? "All" : "すべて").tag("all")
                        Text(english ? "Unrequested" : "未依頼").tag("unrequested")
                        Text(english ? "Requested" : "依頼済").tag("requested")
                        Text(english ? "Unverifiable (\(unverifiableCount))" : "検証不能 (\(unverifiableCount))").tag("unverifiable")
                        Text(english ? "Not detected (\(resolvedRecords.count))" : "再検出なし (\(resolvedRecords.count))").tag("resolved")
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .fixedSize()

                    let actions = HStack(spacing: 8) {
                        if !isResolvedTab {
                            Picker("", selection: $drilldownGrouped) {
                                Text(english ? "Grouped (\(groups.count))" : "グループ (\(groups.count))").tag(true)
                                Text(english ? "List" : "一覧").tag(false)
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            .fixedSize()

                            Picker("", selection: $drilldownSortNewest) {
                                Text(english ? "Priority" : "優先度順").tag(false)
                                Text(english ? "Newest" : "新しい順").tag(true)
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            .fixedSize()
                        }

                        Spacer(minLength: 8)

                        if isResolvedTab {
                            Button {
                                copyResolvedForAIVerification(records: resolvedRecords, tierLabel: filter.tier ?? "ALL")
                            } label: {
                                Label(
                                    english ? "Copy for AI Verification (\(resolvedRecords.count))" : "AI 確認用コピー (\(resolvedRecords.count)件)",
                                    systemImage: "sparkles"
                                )
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .fixedSize()
                            .disabled(resolvedRecords.isEmpty)
                        } else {
                            let unrequestedItems = tierScopedItems.filter { remediationRequests[$0.fingerprint]?.status != "requested" }
                            let unrequestedGroups = groupedDrilldownItems(unrequestedItems)
                            Menu {
                                Button {
                                    copyDrilldownFixPrompt(for: unrequestedGroups)
                                } label: {
                                    Label(
                                        english
                                            ? "Copy Unrequested Only (\(unrequestedItems.count))"
                                            : "未依頼のみ一括コピー (\(unrequestedItems.count)件)",
                                        systemImage: "doc.on.doc"
                                    )
                                }
                                .disabled(unrequestedItems.isEmpty)

                                Button {
                                    copyDrilldownFixPrompt(for: unrequestedGroups)
                                    Task { await toggleRemediationRequest(items: unrequestedItems, requested: true) }
                                } label: {
                                    Label(
                                        english
                                            ? "Copy Unrequested & Mark Requested (\(unrequestedItems.count))"
                                            : "未依頼をコピー＋依頼済みにする (\(unrequestedItems.count)件)",
                                        systemImage: "paperplane.fill"
                                    )
                                }
                                .disabled(unrequestedItems.isEmpty)

                                Divider()

                                Button {
                                    copyDrilldownFixPrompt(for: groups)
                                } label: {
                                    Label(
                                        english
                                            ? "Copy All Visible (\(filteredItems.count))"
                                            : "表示中のすべてをコピー (\(filteredItems.count)件)",
                                        systemImage: "doc.on.doc.fill"
                                    )
                                }
                                .disabled(groups.isEmpty)
                            } label: {
                                if drilldownCopyNotice != nil {
                                    Label(
                                        english ? "Copied" : "コピー済",
                                        systemImage: "checkmark.circle.fill"
                                    )
                                } else {
                                    Label(
                                        unrequestedItems.isEmpty
                                            ? (english ? "Copy Fix Requests" : "修正依頼コピー")
                                            : (english ? "Copy Unrequested (\(unrequestedItems.count))" : "未依頼コピー (\(unrequestedItems.count))"),
                                        systemImage: "doc.on.doc"
                                    )
                                }
                            } primaryAction: {
                                if !unrequestedItems.isEmpty {
                                    copyDrilldownFixPrompt(for: unrequestedGroups)
                                } else {
                                    copyDrilldownFixPrompt(for: groups)
                                }
                            }
                            .menuStyle(.borderedButton)
                            .tint(drilldownCopyNotice != nil ? SemanticColors.role("successText") : nil)
                            .controlSize(.small)
                            .fixedSize()
                            .disabled(groups.isEmpty && unrequestedItems.isEmpty)
                        }
                    }
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 12) {
                            requestPicker
                            actions
                        }
                        VStack(alignment: .leading, spacing: 8) {
                            requestPicker
                            actions
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                if filter.tier == nil && !drilldownItems.isEmpty {
                    let subTiers = ["P0", "P1", "P2", "P3"]
                    HStack(spacing: 6) {
                        let allSel = drilldownSubTierFilter == "ALL"
                        Button {
                            drilldownSubTierFilter = "ALL"
        drilldownCauseFilter = "ALL"
                        } label: {
                            Text(english ? "All (\(drilldownItems.count))" : "すべて (\(drilldownItems.count))")
                                .uiFont(.caption.monospacedDigit().weight(allSel ? .bold : .medium))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(allSel ? Color.accentColor.opacity(0.22) : Color(nsColor: .controlBackgroundColor), in: Capsule())
                                .overlay(Capsule().stroke(allSel ? Color.accentColor : Color.secondary.opacity(0.25), lineWidth: 1))
                                .foregroundStyle(allSel ? Color.accentColor : .secondary)
                        }
                        .buttonStyle(.plain)

                        ForEach(subTiers, id: \.self) { t in
                            let cnt = drilldownItems.filter { $0.tier.uppercased() == t }.count
                            let isSel = drilldownSubTierFilter == t
                            let tint = SemanticColors.tierColor(t)
                            Button {
                                drilldownSubTierFilter = t
                            } label: {
                                Text("\(t) (\(cnt))")
                                    .uiFont(.caption.monospacedDigit().weight(isSel ? .bold : .medium))
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 4)
                                    .background(isSel ? tint.opacity(0.22) : Color(nsColor: .controlBackgroundColor), in: Capsule())
                                    .overlay(Capsule().stroke(isSel ? tint : Color.secondary.opacity(0.25), lineWidth: 1))
                                    .foregroundStyle(isSel ? tint : (cnt > 0 ? tint.opacity(0.85) : .secondary.opacity(0.55)))
                            }
                            .buttonStyle(.plain)
                        }
                        Spacer()
                    }
                }
                if !drilldownItems.isEmpty {
                    recoveryControlPanel(tierScopedItems: tierScopedItems, filter: filter)
                }
                if !drilldownItems.isEmpty {
                    HStack(spacing: 6) {
                        Image(systemName: "paperplane")
                            .uiFont(.caption2)
                            .foregroundStyle(SemanticColors.role("infoText"))
                        Text(
                            english
                                ? "Mark as Requested (paperplane) tracks findings in the Dashboard's Remediation Request Tracker with elapsed days and automatic resolution on re-scan."
                                : "紙飛行機ボタン（依頼済みにする）でチェックした指摘はダッシュボードの「修正依頼トラッカー」に記録され、経過日数と再スキャン時の自動解消を追跡します。"
                        )
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                    }
                }
                Divider()
                if loadingDrilldown {
                    ProgressView(english ? "Loading findings..." : "指摘を読み込み中…")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if isResolvedTab {
                    if resolvedRecords.isEmpty {
                        ContentUnavailableView(
                            english ? "No undetected findings yet" : "再検出なしの指摘はまだありません",
                            systemImage: "checkmark.seal"
                        )
                    } else {
                        List(resolvedRecords) { rec in
                            let badge = rec.indexCode.isEmpty ? rec.tier : rec.indexCode
                            HStack(alignment: .top, spacing: 10) {
                                Text(badge)
                                    .uiFont(.caption2.monospaced().bold())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(SemanticColors.role("successText").opacity(0.18), in: Capsule())
                                    .foregroundStyle(SemanticColors.role("successText"))
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Text(localizedFindingTitle(rec.title))
                                            .uiFont(.subheadline.weight(.semibold))
                                            .lineLimit(2)
                                        Text(english ? "Not detected" : "再検出なし・要確認")
                                            .uiFont(.caption2.bold())
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(SemanticColors.role("successText").opacity(0.16), in: Capsule())
                                            .foregroundStyle(SemanticColors.role("successText"))
                                    }
                                    HStack(spacing: 6) {
                                        Text("\(rec.repo) · \(rec.file)")
                                            .uiFont(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                        if let sha = rec.resolvedCommit, !sha.isEmpty {
                                            Text("HEAD: \(String(sha.prefix(7)))")
                                                .uiFont(.caption2.monospaced())
                                                .foregroundStyle(.tertiary)
                                        }
                                    }
                                    HStack(spacing: 8) {
                                        if let reqDate = formattedAnalysisDate(rec.requestedAt) {
                                            Text(english ? "Requested: \(reqDate)" : "依頼日: \(reqDate)")
                                        }
                                        if let resAt = rec.resolvedAt, let resDate = formattedAnalysisDate(resAt) {
                                            Text(english ? "Resolved: \(resDate)" : "修正確認: \(resDate)")
                                                .foregroundStyle(SemanticColors.role("successText"))
                                        }
                                    }
                                    .uiFont(.caption2.monospacedDigit())
                                    .foregroundStyle(.tertiary)
                                }
                                Spacer()
                                Button {
                                    copyResolvedForAIVerification(records: [rec], tierLabel: rec.tier)
                                } label: {
                                    Label(english ? "Copy for AI" : "AI確認コピー", systemImage: "sparkles")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            .padding(.vertical, 4)
                        }
                    }
                } else if filteredItems.isEmpty {
                    ContentUnavailableView(
                        english ? "No matching findings" : "該当する指摘はありません",
                        systemImage: "checkmark.shield"
                    )
                } else if drilldownGrouped {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 10) {
                            ForEach(groups) { group in
                                let isExpanded = expandedDrilldownGroups.contains(group.id)
                                let reqMatches = group.items.compactMap { remediationRequests[$0.fingerprint] }.filter { $0.status == "requested" }
                                let allRequested = !group.items.isEmpty && reqMatches.count == group.items.count
                                let maxElapsed = reqMatches.map(\.elapsedDays).max() ?? 0
                                let singleRepo = group.repoCount == 1 ? group.items.first?.repoName : nil
                                VStack(alignment: .leading, spacing: 0) {
                                    HStack(spacing: 8) {
                                        Button {
                                            if isExpanded {
                                                expandedDrilldownGroups.remove(group.id)
                                            } else {
                                                expandedDrilldownGroups.insert(group.id)
                                            }
                                        } label: {
                                            HStack(spacing: 6) {
                                                Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                                                    .uiFont(.caption.weight(.semibold))
                                                    .foregroundStyle(.secondary)
                                                    .frame(width: 12)
                                                Text(group.tier)
                                                    .uiFont(.caption2.bold())
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(group.tierColor.opacity(0.18), in: Capsule())
                                                    .foregroundStyle(group.tierColor)
                                            }
                                        }
                                        .buttonStyle(.plain)
                                        Button {
                                            riskGuideGroupID = (riskGuideGroupID == group.id) ? nil : group.id
                                        } label: {
                                            HStack(spacing: 5) {
                                                Text(localizedFindingTitle(group.title))
                                                    .uiFont(.subheadline.weight(.semibold))
                                                    .lineLimit(2)
                                                    .multilineTextAlignment(.leading)
                                                Image(systemName: "info.circle")
                                                    .uiFont(.caption)
                                                    .foregroundStyle(SemanticColors.role("infoText"))
                                            }
                                        }
                                        .buttonStyle(.plain)
                                        .help(english ? "Click to see what this risk means and how to fix it" : "クリックしてこの指摘の危険性・影響・修正方法を表示")
                                        .popover(
                                            isPresented: Binding(
                                                get: { riskGuideGroupID == group.id },
                                                set: { if !$0 && riskGuideGroupID == group.id { riskGuideGroupID = nil } }
                                            ),
                                            arrowEdge: .bottom
                                        ) {
                                            if let rep = group.items.first {
                                                riskGuidePopoverView(for: rep, itemCount: group.items.count, repoCount: group.repoCount)
                                            }
                                        }
                                        if let rep = group.items.first, !rep.owaspId.isEmpty {
                                            let ov = rep.owaspVersion.isEmpty ? owaspActiveVersion : rep.owaspVersion
                                            Text("OWASP \(rep.owaspId)")
                                                .uiFont(.caption2.monospaced().weight(.medium))
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(Color.secondary.opacity(0.14), in: Capsule())
                                                .foregroundStyle(.secondary)
                                                .help(
                                                    rep.owaspLabel.isEmpty
                                                        ? "OWASP Top 10:\(ov) — \(rep.owaspId)"
                                                        : "OWASP Top 10:\(ov) — \(rep.owaspId): \(rep.owaspLabel)"
                                                )
                                        }
                                        if let rep = group.items.first, rep.isUnverifiable {
                                            verifiabilityBadge(for: rep)
                                        }
                                        Spacer()
                                        if !reqMatches.isEmpty {
                                            let badgeColor: Color = maxElapsed >= 3 ? SemanticColors.role("warningText") : SemanticColors.role("infoText")
                                            let badgeText: String = {
                                                if allRequested {
                                                    return maxElapsed >= 1
                                                        ? (english ? "Requested (\(maxElapsed)d)" : "依頼済 (\(maxElapsed)日)")
                                                        : (english ? "Requested" : "依頼済")
                                                }
                                                return english ? "\(reqMatches.count)/\(group.items.count) req" : "\(reqMatches.count)/\(group.items.count) 依頼済"
                                            }()
                                            Text(badgeText)
                                                .uiFont(.caption2.bold())
                                                .padding(.horizontal, 7)
                                                .padding(.vertical, 2)
                                                .background(badgeColor.opacity(0.18), in: Capsule())
                                                .foregroundStyle(badgeColor)
                                        }
                                        Text(
                                            english
                                                ? "\(group.items.count) items · \(group.repoCount) repos"
                                                : "\(group.items.count)件 · \(group.repoCount)リポジトリ"
                                        )
                                        .uiFont(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                        Button {
                                            if allRequested {
                                                pendingUnmarkItems = group.items
                                            } else {
                                                Task { await toggleRemediationRequest(items: group.items, requested: true) }
                                            }
                                        } label: {
                                            Label(
                                                allRequested
                                                    ? (english ? "Unmark" : "依頼解除")
                                                    : (english ? "Mark Requested" : "依頼済みにする"),
                                                systemImage: allRequested ? "checkmark.circle.fill" : "paperplane"
                                            )
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                        .help(
                                            allRequested
                                                ? (english ? "Remove this group from Remediation Request Tracker" : "このグループの依頼済み記録を解除")
                                                : (english ? "Track this group in Remediation Request Tracker (elapsed days & auto-resolve on re-scan)" : "このグループを「修正依頼トラッカー」に記録（経過日数・再スキャン時の自動解消を追跡）")
                                        )
                                        if let targetRepo = singleRepo, targetRepo.contains("/") {
                                            Button {
                                                Task { await createGitHubIssue(for: group, repo: targetRepo) }
                                            } label: {
                                                if creatingIssueGroupID == group.id {
                                                    ProgressView().controlSize(.small)
                                                } else {
                                                    Label(english ? "Issue" : "Issue起票", systemImage: "exclamationmark.circle")
                                                }
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)
                                            .disabled(creatingIssueGroupID != nil)
                                            .help(english ? "Create a GitHub Issue via gh CLI and mark as requested" : "gh CLI で GitHub Issue を起票して依頼済みに記録")
                                        }
                                        Button {
                                            copyDrilldownFixPrompt(for: [group])
                                        } label: {
                                            Label(
                                                english ? "Copy Fix Request" : "一括修正依頼をコピー",
                                                systemImage: "doc.on.doc"
                                            )
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.small)
                                    }
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 10)
                                    .background(Color(nsColor: .controlBackgroundColor))

                                    if isExpanded {
                                        Divider()
                                        VStack(alignment: .leading, spacing: 0) {
                                            ForEach(group.items) { item in
                                                let rec = remediationRequests[item.fingerprint]
                                                let isReq = rec?.status == "requested"
                                                let isDetailOpen = expandedDrilldownItemIDs.contains(item.id)
                                                VStack(alignment: .leading, spacing: 6) {
                                                HStack(alignment: .top, spacing: 10) {
                                                    VStack(alignment: .leading, spacing: 3) {
                                                        HStack(spacing: 6) {
                                                            if !item.indexCode.isEmpty {
                                                                Text(item.indexCode)
                                                                    .uiFont(.caption2.monospaced().bold())
                                                                    .padding(.horizontal, 6)
                                                                    .padding(.vertical, 1)
                                                                    .background(item.tierColor.opacity(0.16), in: RoundedRectangle(cornerRadius: 4))
                                                                    .foregroundStyle(item.tierColor)
                                                            }
                                                            Text(item.repoName)
                                                                .uiFont(.caption.weight(.semibold))
                                                            if !item.owaspId.isEmpty {
                                        let ov = item.owaspVersion.isEmpty ? owaspActiveVersion : item.owaspVersion
                                        Text("OWASP \(item.owaspId)")
                                            .uiFont(.caption2.monospaced().weight(.medium))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(Color.secondary.opacity(0.14), in: Capsule())
                                            .foregroundStyle(.secondary)
                                            .help(
                                                item.owaspLabel.isEmpty
                                                    ? "OWASP Top 10:\(ov) — \(item.owaspId)"
                                                    : "OWASP Top 10:\(ov) — \(item.owaspId): \(item.owaspLabel)"
                                            )
                                    }
                                                            verifiabilityBadge(for: item)
                                                            if let rec, isReq {
                                                                let col: Color = rec.elapsedDays >= 3 ? SemanticColors.role("warningText") : SemanticColors.role("infoText")
                                                                Text(rec.elapsedDays >= 1
                                                                    ? (english ? "Requested \(rec.elapsedDays)d ago" : "依頼済 \(rec.elapsedDays)日経過")
                                                                    : (english ? "Requested" : "依頼済"))
                                                                    .uiFont(.caption2.bold())
                                                                    .padding(.horizontal, 6)
                                                                    .padding(.vertical, 1)
                                                                    .background(col.opacity(0.16), in: Capsule())
                                                                    .foregroundStyle(col)
                                                            }
                                                            if let issueStr = rec?.issueUrl, !issueStr.isEmpty, let url = URL(string: issueStr) {
                                                                Button {
                                                                    NSWorkspace.shared.open(url)
                                                                } label: {
                                                                    Text("Issue ↗")
                                                                        .uiFont(.caption2.weight(.semibold))
                                                                        .foregroundStyle(SemanticColors.role("actionText"))
                                                                }
                                                                .buttonStyle(.plain)
                                                            }
                                                        }
                                                        Text(item.file.isEmpty ? item.title : item.file)
                                                            .uiFont(.caption.monospaced())
                                                            .foregroundStyle(.secondary)
                                                            .lineLimit(1)
                                                        if !item.reason.isEmpty {
                                                            Text(localizedPriorityReason(item.reason))
                                                                .uiFont(.caption2)
                                                                .foregroundStyle(.tertiary)
                                                                .lineLimit(1)
                                                        }
                                                        verifiabilityInlineNote(for: item)
                                                    }
                                                    Spacer()
                                                    Button {
                                                        if isReq {
                                                            pendingUnmarkItems = [item]
                                                        } else {
                                                            Task { await toggleRemediationRequest(items: [item], requested: true) }
                                                        }
                                                    } label: {
                                                        Image(systemName: isReq ? "checkmark.circle.fill" : "paperplane")
                                                            .foregroundStyle(isReq ? SemanticColors.role("infoText") : .secondary)
                                                    }
                                                    .buttonStyle(.bordered)
                                                    .controlSize(.small)
                                                    .help(isReq ? (english ? "Unmark requested" : "依頼済みを解除") : (english ? "Mark as requested on Slack" : "Slack 依頼済みにする"))
                                                    Button {
                                                        runCrossCheck(for: item)
                                                    } label: {
                                                        Label(english ? "Verify" : "AI検証", systemImage: "checkmark.seal")
                                                    }
                                                    .buttonStyle(.bordered)
                                                    .controlSize(.small)
                                                    .help(english ? "Cross-check real-code exploitability with Primary & Second-Opinion AI" : "メイン AI＋セカンドオピニオン AI で実コード到達可能性をクロスチェック")
                                                    Button {
                                                        if isDetailOpen {
                                                            expandedDrilldownItemIDs.remove(item.id)
                                                        } else {
                                                            expandedDrilldownItemIDs.insert(item.id)
                                                        }
                                                    } label: {
                                                        Text(isDetailOpen ? (english ? "Hide" : "閉じる") : (english ? "Details" : "詳細"))
                                                    }
                                                    .buttonStyle(.bordered)
                                                    .controlSize(.small)
                                                    Button(english ? "Open" : "開く") {
                                                        openDrilldownFinding(item)
                                                    }
                                                    .buttonStyle(.bordered)
                                                    .controlSize(.small)
                                                }
                                                if isDetailOpen {
                                                    inlineFindingDetailBlock(item)
                                                }
                                                }
                                                .padding(.horizontal, 14)
                                                .padding(.vertical, 8)
                                                if item.id != group.items.last?.id {
                                                    Divider().padding(.leading, 14)
                                                }
                                            }
                                        }
                                        .background(Color(nsColor: .windowBackgroundColor).opacity(0.45))
                                    }
                                }
                                .clipShape(RoundedRectangle(cornerRadius: 8))
                                .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.45)))
                            }
                        }
                        .padding(.vertical, 2)
                    }
                } else {
                    List(filteredItems) { item in
                        let rec = remediationRequests[item.fingerprint]
                        let isReq = rec?.status == "requested"
                        let isDetailOpen = expandedDrilldownItemIDs.contains(item.id)
                        VStack(alignment: .leading, spacing: 6) {
                        HStack(alignment: .top, spacing: 10) {
                            Text(item.indexCode.isEmpty ? item.tier : item.indexCode)
                                .uiFont(.caption2.monospaced().bold())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(item.tierColor.opacity(0.18), in: Capsule())
                                .foregroundStyle(item.tierColor)
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Button {
                                        riskGuideItemID = (riskGuideItemID == item.id) ? nil : item.id
                                    } label: {
                                        HStack(spacing: 5) {
                                            Text(localizedFindingTitle(item.title))
                                                .uiFont(.subheadline.weight(.semibold))
                                                .lineLimit(2)
                                                .multilineTextAlignment(.leading)
                                            Image(systemName: "info.circle")
                                                .uiFont(.caption)
                                                .foregroundStyle(SemanticColors.role("infoText"))
                                        }
                                    }
                                    .buttonStyle(.plain)
                                    .help(english ? "Click to see what this risk means and how to fix it" : "クリックしてこの指摘の危険性・影響・修正方法を表示")
                                    .popover(
                                        isPresented: Binding(
                                            get: { riskGuideItemID == item.id },
                                            set: { if !$0 && riskGuideItemID == item.id { riskGuideItemID = nil } }
                                        ),
                                        arrowEdge: .bottom
                                    ) {
                                        riskGuidePopoverView(for: item, itemCount: 1, repoCount: 1)
                                    }
                                    if !item.owaspId.isEmpty {
                                        let ov = item.owaspVersion.isEmpty ? owaspActiveVersion : item.owaspVersion
                                        Text("OWASP \(item.owaspId)")
                                            .uiFont(.caption2.monospaced().weight(.medium))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(Color.secondary.opacity(0.14), in: Capsule())
                                            .foregroundStyle(.secondary)
                                            .help(
                                                item.owaspLabel.isEmpty
                                                    ? "OWASP Top 10:\(ov) — \(item.owaspId)"
                                                    : "OWASP Top 10:\(ov) — \(item.owaspId): \(item.owaspLabel)"
                                            )
                                    }
                                    verifiabilityBadge(for: item)
                                    if let rec, isReq {
                                        Text(rec.elapsedDays >= 1 ? (english ? "Requested \(rec.elapsedDays)d" : "依頼済 \(rec.elapsedDays)日") : (english ? "Requested" : "依頼済"))
                                            .uiFont(.caption2.bold())
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(SemanticColors.role("infoText").opacity(0.16), in: Capsule())
                                            .foregroundStyle(SemanticColors.role("infoText"))
                                    }
                                }
                                Text("\(item.repoName) · \(item.file)")
                                    .uiFont(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                if !item.reason.isEmpty {
                                    Text(localizedPriorityReason(item.reason))
                                        .uiFont(.caption2)
                                        .foregroundStyle(.tertiary)
                                        .lineLimit(1)
                                }
                                verifiabilityInlineNote(for: item)
                            }
                            Spacer()
                            Button {
                                if isReq {
                                    pendingUnmarkItems = [item]
                                } else {
                                    Task { await toggleRemediationRequest(items: [item], requested: true) }
                                }
                            } label: {
                                Image(systemName: isReq ? "checkmark.circle.fill" : "paperplane")
                                    .foregroundStyle(isReq ? SemanticColors.role("infoText") : .secondary)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            Button {
                                if isDetailOpen {
                                    expandedDrilldownItemIDs.remove(item.id)
                                } else {
                                    expandedDrilldownItemIDs.insert(item.id)
                                }
                            } label: {
                                Text(isDetailOpen ? (english ? "Hide" : "閉じる") : (english ? "Details" : "詳細"))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            Button(english ? "Open" : "開く") {
                                openDrilldownFinding(item)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        if isDetailOpen {
                            inlineFindingDetailBlock(item)
                        }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .padding(20)
            .frame(minWidth: 960, minHeight: 560)
            .sheet(item: $externalReviewTarget) { target in
                externalReviewSheetView(for: target)
            }
            .overlay(alignment: .topTrailing) {
                if let notice = drilldownCopyNotice {
                    HStack(spacing: 6) {
                        Image(systemName: "checkmark.circle.fill")
                        Text(notice)
                    }
                    .uiFont(.caption.weight(.semibold))
                    .foregroundStyle(SemanticColors.role("successText"))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(.ultraThinMaterial, in: Capsule())
                    .overlay(Capsule().stroke(SemanticColors.role("successText").opacity(0.45), lineWidth: 1))
                    .shadow(color: .black.opacity(0.28), radius: 8, y: 3)
                    .padding(.top, 96)
                    .padding(.trailing, 20)
                    .allowsHitTesting(false)
                    .transition(.opacity.combined(with: .move(edge: .top)))
                }
            }
            .overlay(alignment: .bottom) {
                if !lastUnmarkedRecords.isEmpty {
                    undoUnmarkToastBar()
                }
            }
            .animation(.easeInOut(duration: 0.18), value: drilldownCopyNotice)
            .animation(.easeInOut(duration: 0.18), value: lastUnmarkedRecords.count)
            .alert(
                pendingUnmarkItems.count > 1
                    ? (english
                       ? "Unmark \(pendingUnmarkItems.count) requested findings?"
                       : "\(pendingUnmarkItems.count) 件の「依頼済み」を解除しますか？")
                    : (english
                       ? "Unmark this finding as requested?"
                       : "この指摘の「依頼済み」を解除しますか？"),
                isPresented: Binding(
                    get: { drilldownFilter != nil && !pendingUnmarkItems.isEmpty },
                    set: { if !$0 { pendingUnmarkItems = [] } }
                )
            ) {
                Button(english ? "Cancel" : "キャンセル", role: .cancel) {
                    pendingUnmarkItems = []
                }
                Button(
                    pendingUnmarkItems.count > 1
                        ? (english ? "Unmark \(pendingUnmarkItems.count) Items" : "\(pendingUnmarkItems.count) 件を解除する")
                        : (english ? "Unmark" : "解除する"),
                    role: .destructive
                ) {
                    let targets = pendingUnmarkItems
                    pendingUnmarkItems = []
                    Task { await toggleRemediationRequest(items: targets, requested: false) }
                }
            } message: {
                Text(
                    english
                        ? "This removes the request tracking and elapsed-day record. You can still Undo immediately after."
                        : "依頼済みマークと経過日数の記録が解除されます（解除直後は「元に戻す」で復元できます）。"
                )
            }
            .applyAppFontScale(uiFontScale)
        }
        .alert(
            pendingUnmarkItems.count > 1
                ? (english
                   ? "Unmark \(pendingUnmarkItems.count) requested findings?"
                   : "\(pendingUnmarkItems.count) 件の「依頼済み」を解除しますか？")
                : (english
                   ? "Unmark this finding as requested?"
                   : "この指摘の「依頼済み」を解除しますか？"),
            isPresented: Binding(
                get: { drilldownFilter == nil && !pendingUnmarkItems.isEmpty },
                set: { if !$0 { pendingUnmarkItems = [] } }
            )
        ) {
            Button(english ? "Cancel" : "キャンセル", role: .cancel) {
                pendingUnmarkItems = []
            }
            Button(
                pendingUnmarkItems.count > 1
                    ? (english ? "Unmark \(pendingUnmarkItems.count) Items" : "\(pendingUnmarkItems.count) 件を解除する")
                    : (english ? "Unmark" : "解除する"),
                role: .destructive
            ) {
                let targets = pendingUnmarkItems
                pendingUnmarkItems = []
                Task { await toggleRemediationRequest(items: targets, requested: false) }
            }
        } message: {
            Text(
                english
                    ? "This removes the request tracking and elapsed-day record. You can still Undo immediately after."
                    : "依頼済みマークと経過日数の記録が解除されます（解除直後は「元に戻す」で復元できます）。"
            )
        }
        .overlay(alignment: .bottom) {
            if drilldownFilter == nil && !lastUnmarkedRecords.isEmpty {
                undoUnmarkToastBar()
            }
        }
        .sheet(isPresented: $showRemediationTrackerSheet) {
            remediationTrackerSheet()
                .applyAppFontScale(uiFontScale)
        }
        .sheet(isPresented: $showAddRepoSheet) {
            addRepositorySheet()
                .frame(width: 520)
                .applyAppFontScale(uiFontScale)
        }
        .sheet(isPresented: $showDastSheet) {
            dastScanSheet()
                .applyAppFontScale(uiFontScale)
        }
        .sheet(isPresented: $showCodeqlSheet) {
            codeqlScanSheet()
                .applyAppFontScale(uiFontScale)
        }
        .overlay(alignment: .bottomTrailing) {
            VStack(alignment: .trailing, spacing: 8) {
                if dastScanning && !showDastSheet {
                    Button {
                        showDastSheet = true
                    } label: {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(
                                    english
                                        ? "DAST Scanning (\(min(dastJobCompleted + 1, max(1, dastJobTotal)))/\(max(1, dastJobTotal))) · ~\(formatDurationShort(dastJobEta)) left"
                                        : "外形診断 DAST 実行中 (\(min(dastJobCompleted + 1, max(1, dastJobTotal)))/\(max(1, dastJobTotal))) · 残り約 \(formatDurationShort(dastJobEta))"
                                )
                                .uiFont(.caption.weight(.semibold))
                                if !dastJobTarget.isEmpty {
                                    Text(dastJobTarget)
                                        .uiFont(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 10))
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.accentColor.opacity(0.45), lineWidth: 1))
                        .shadow(color: .black.opacity(0.28), radius: 8, y: 3)
                    }
                    .buttonStyle(.plain)
                }
                if codeqlScanning && !showCodeqlSheet {
                    Button {
                        showCodeqlSheet = true
                    } label: {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(
                                    english
                                        ? "CodeQL Deep Scan (\(min(codeqlJobCompleted + 1, max(1, codeqlJobTotal)))/\(max(1, codeqlJobTotal))) · ~\(formatDurationShort(codeqlJobEta)) left"
                                        : "CodeQL 深掘り解析中 (\(min(codeqlJobCompleted + 1, max(1, codeqlJobTotal)))/\(max(1, codeqlJobTotal))) · 残り約 \(formatDurationShort(codeqlJobEta))"
                                )
                                .uiFont(.caption.weight(.semibold))
                                if !codeqlJobTarget.isEmpty {
                                    Text(codeqlJobTarget)
                                        .uiFont(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 10))
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.accentColor.opacity(0.45), lineWidth: 1))
                        .shadow(color: .black.opacity(0.28), radius: 8, y: 3)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(16)
        }
        .sheet(item: $tierDeltaSheetContext) { ctx in
            tierDeltaDetailSheet(ctx)
                .applyAppFontScale(uiFontScale)
        }
        .sheet(isPresented: $showClientReportStudio) {
            ClientReportStudioView(
                port: backend.port,
                english: english,
                repoNames: repositories.map(\.name),
                initialRepo: clientReportStudioInitialRepo,
                onClose: { showClientReportStudio = false }
            )
            .applyAppFontScale(uiFontScale)
        }
        .sheet(isPresented: $showNotificationSettingsSheet) {
            notificationSettingsSheet()
                .applyAppFontScale(uiFontScale)
        }
        .sheet(item: $crossCheckTarget) { item in
            crossCheckResultSheet(for: item)
                .frame(minWidth: 640, minHeight: 380)
                .applyAppFontScale(uiFontScale)
        }
        .confirmationDialog(
            reposPendingDeletion.count > 1
                ? (english
                   ? "Remove \(reposPendingDeletion.count) selected repositories from RepoAUDT?"
                   : "選択した \(reposPendingDeletion.count) 件のリポジトリを RepoAUDT から削除しますか？")
                : (english
                   ? "Remove \"\(reposPendingDeletion.first?.name ?? "")\" from RepoAUDT?"
                   : "「\(reposPendingDeletion.first?.name ?? "")」を RepoAUDT から削除しますか？"),
            isPresented: Binding(
                get: { !reposPendingDeletion.isEmpty },
                set: { if !$0 { reposPendingDeletion = [] } }
            ),
            titleVisibility: .visible
        ) {
            if !reposPendingDeletion.isEmpty {
                let targets = reposPendingDeletion
                Button(
                    targets.count > 1
                        ? (english ? "Remove \(targets.count) Repositories" : "\(targets.count) 件を削除")
                        : (english ? "Remove" : "削除"),
                    role: .destructive
                ) {
                    reposPendingDeletion = []
                    Task { await deleteRepositories(targets) }
                }
            }
            Button(english ? "Cancel" : "キャンセル", role: .cancel) {
                reposPendingDeletion = []
            }
        } message: {
            Text(english
                 ? "Local diagrams and audit data will be removed. Your GitHub remote repositories will not be affected."
                 : "ローカルの構成図・監査データは削除されます。GitHub 上のリモートリポジトリには影響しません。")
        }
        .alert(
            english ? "Repository Action Failed" : "リポジトリ操作に失敗しました",
            isPresented: Binding(
                get: { repoActionError != nil },
                set: { if !$0 { repoActionError = nil } }
            )
        ) {
            Button("OK", role: .cancel) { repoActionError = nil }
        } message: {
            Text(repoActionError ?? "")
        }
        .alert(
            english ? "New Version Available on GitHub" : "GitHub に新しいバージョンがあります",
            isPresented: Binding(
                get: { appUpdatePrompt != nil },
                set: { if !$0 { appUpdatePrompt = nil } }
            )
        ) {
            if let info = appUpdatePrompt, !info.dirty {
                Button(english ? "Update & Relaunch" : "アップデートして再起動") {
                    appUpdatePrompt = nil
                    Task { await applyAppUpdate() }
                }
            }
            Button(english ? "Close" : "閉じる", role: .cancel) {
                appUpdatePrompt = nil
            }
        } message: {
            if let info = appUpdatePrompt {
                if info.dirty {
                    Text(english
                         ? "\(info.behindCount) new commit(s) on origin/main (\(info.localCommit) → \(info.remoteCommit)), but local uncommitted changes exist. Commit or stash them before updating."
                         : "origin/main に \(info.behindCount) 件の更新があります（\(info.localCommit) → \(info.remoteCommit)）が、ローカルに未コミットの変更があるため自動更新できません。変更をコミットまたは退避してから再実行してください。")
                } else {
                    Text(english
                         ? "\(info.behindCount) new commit(s) (\(info.localCommit) → \(info.remoteCommit))\nLatest: \(info.latestMessage)\n\nRepoAUDT Mac will rebuild and relaunch automatically."
                         : "\(info.behindCount) 件の更新があります（\(info.localCommit) → \(info.remoteCommit)）\n最新: \(info.latestMessage)\n\n更新後にビルドして自動で再起動します。")
                }
            }
        }
        .alert(
            english ? "App Update" : "アプリのアップデート",
            isPresented: Binding(
                get: { appUpdateStatusMessage != nil },
                set: { if !$0 { appUpdateStatusMessage = nil } }
            )
        ) {
            Button("OK", role: .cancel) { appUpdateStatusMessage = nil }
        } message: {
            Text(appUpdateStatusMessage ?? "")
        }
    }

    private var repositoriesSectionHeader: some View {
        let titleText = english ? "Repositories (\(repositories.count))" : "リポジトリ (\(repositories.count))"
        let helpText = repositoriesExpanded
            ? (english ? "Collapse repositories" : "リポジトリ一覧を折りたたむ")
            : (english ? "Expand repositories" : "リポジトリ一覧を展開する")
        let sortHelp = english
            ? "Sort repositories (\(sortOrder.title(english: true)))"
            : "並び替え (\(sortOrder.title(english: false)))"
        return HStack(spacing: 6) {
            Button {
                withAnimation(.easeInOut(duration: 0.15)) {
                    repositoriesExpanded.toggle()
                }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: repositoriesExpanded ? "chevron.down" : "chevron.right")
                        .uiFont(.caption2.weight(.semibold))
                    Text(titleText)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(helpText)
            Spacer()
            Menu {
                Picker(english ? "Sort" : "並び替え", selection: $sortOrderRaw) {
                    ForEach(RepositorySortOrder.allCases) { option in
                        Text(option.title(english: english)).tag(option.rawValue)
                    }
                }
                .pickerStyle(.inline)
                .labelsHidden()
            } label: {
                HStack(spacing: 3) {
                    Image(systemName: "arrow.up.arrow.down")
                        .uiFont(.caption2)
                    Text(sortOrder.shortTitle(english: english))
                        .uiFont(.caption2.weight(.medium))
                }
                .foregroundStyle(sortOrder == .defaultOrder ? Color.secondary : Color.accentColor)
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .help(sortHelp)
        }
    }

    private func showPage(_ next: WorkspacePage) {
        coordinator.page = next
        selection = [next.rawValue]
        coordinator.send("page", value: next.command)
    }

    private var loadingView: some View {
        VStack(spacing: 16) {
            if let error = coordinator.loadError {
                Image(systemName: "exclamationmark.octagon").uiFont(.largeTitle).foregroundStyle(SemanticColors.role("dangerText"))
                Text(english ? "Could not load the workspace" : "ワークスペースを読み込めません")
                    .uiFont(.title2.bold())
                Text(error).uiFont(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                Button(english ? "Try again" : "再試行") { coordinator.reload() }
            } else {
                ProgressView()
                Text(english ? "Loading saved analyses…" : "保存済みの解析を読み込み中…")
                    .foregroundStyle(.secondary)
            }
        }
        .padding(32)
    }

    private var appVersionLabel: String {
        let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.2.0"
        return headerCommit.isEmpty ? "v\(ver)" : "v\(ver) (\(headerCommit))"
    }

    private var dashboard: some View {
        let allRepos = coordinator.repositories
        return ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .center, spacing: 12) {
                    Text(english ? "Automated Repository Audit" : "リポジトリ自動監査")
                        .uiFont(.title2.bold())
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                    Text(appVersionLabel)
                        .uiFont(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(Color.secondary.opacity(0.16), in: Capsule())
                        .fixedSize(horizontal: true, vertical: false)
                    Picker("", selection: $dashboardLayoutStyle) {
                        Text(english ? "Simple" : "かんたん").tag("simple")
                        Text(english ? "Standard" : "標準").tag("executive")
                        Text(english ? "Detailed" : "詳細").tag("classic")
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: CGFloat((230.0 * max(1.0, UIFontScale.clamp(uiFontScale))).rounded()))
                    .help(
                        english
                            ? "Simple: Non-engineer view / Standard: Visual overview with charts / Detailed: Full audit tools & commit monitor"
                            : "かんたん: 非エンジニア向け / 標準: グラフで全体把握 / 詳細: コミット監視・監査エンジン等すべての機能"
                    )
                    Spacer(minLength: 8)
                    if dashboardLayoutStyle != "simple" {
                        Menu {
                            Button {
                                Task { await reloadAndAnalyzeRepositories(force: false) }
                            } label: {
                                Label(
                                    english ? "Analyze Updated Only (Skip Unchanged)" : "変更ありのみ解析（変更なしはスキップ）",
                                    systemImage: "play.fill"
                                )
                            }
                            Button {
                                Task { await reloadAndAnalyzeRepositories(force: true) }
                            } label: {
                                Label(
                                    english ? "Force Full Re-analysis (Ignore Unchanged)" : "強制的に全リポジトリを再解析（スキップなし）",
                                    systemImage: "arrow.clockwise"
                                )
                            }
                        } label: {
                            Label(english ? "Analyze All" : "全リポジトリを解析", systemImage: "play.fill")
                        } primaryAction: {
                            Task { await reloadAndAnalyzeRepositories(force: false) }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(refreshingList || !backend.isReady || allRepos.isEmpty)
                        .help(english ? "Click to analyze updated repos, or open menu to force full re-analysis" : "クリックで変更ありを解析、右のメニューから「強制的に全リポジトリを再解析」を選択できます")
                        .opacity(syncProgress == nil ? 1 : 0)
                        .accessibilityHidden(syncProgress != nil)
                        .allowsHitTesting(syncProgress == nil)
                        .overlay {
                            if let progress = syncProgress { auditProgressButton(progress) }
                        }
                        Button {
                            addRepoError = nil
                            showAddRepoSheet = true
                        } label: {
                            Label(english ? "Add Repository" : "リポジトリを追加", systemImage: "plus")
                                .foregroundStyle(.primary)
                        }
                        .buttonStyle(.bordered)
                        .disabled(!backend.isReady)
                        .help(english ? "Analyze a GitHub URL" : "GitHub URL を指定して解析")
                        Divider()
                            .frame(height: 18)
                    } else if let progress = syncProgress {
                        auditProgressButton(progress).frame(width: 136)
                    }
                    VStack(alignment: .trailing, spacing: 2) {
                        Text(appVersionLabel)
                            .uiFont(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                        if !lastUpdateCheckLabel.isEmpty {
                            Text(english ? "Checked: \(lastUpdateCheckLabel)" : "確認: \(lastUpdateCheckLabel)")
                                .uiFont(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Button {
                        Task { await checkForAppUpdates() }
                    } label: {
                        if checkingAppUpdate {
                            HStack(spacing: 5) {
                                ProgressView().controlSize(.small)
                                Text(english ? "Checking…" : "確認中…")
                            }
                        } else if applyingAppUpdate {
                            HStack(spacing: 5) {
                                ProgressView().controlSize(.small)
                                Text(english ? "Updating…" : "更新中…")
                            }
                        } else {
                            Label(english ? "Update" : "アップデート", systemImage: "arrow.down.circle")
                                .foregroundStyle(.primary)
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(!backend.isReady || checkingAppUpdate || applyingAppUpdate)
                }
                .task {
                    await refreshDashboardVersionHeader()
                    await refreshGithubHealthStatus()
                    await fetchMonitorStatus()
                }
                .task(id: backend.isReady) {
                    guard backend.isReady else { return }
                    await refreshAspmPortfolio()
                    await refreshRemediationRequests()
                    await refreshSimpleActionableFindings()
                    await refreshThreatFeed(force: false)
                    await refreshEngineStatus(force: false)
                    while !Task.isCancelled {
                        await fetchMonitorStatus()
                        if monitorChecking {
                            try? await Task.sleep(for: .seconds(2))
                            continue
                        }
                        await refreshAspmPortfolio()
                        await refreshRemediationRequests()
                        await refreshSimpleActionableFindings()
                        try? await Task.sleep(for: .seconds(15))
                    }
                }
                if let ghIssue = githubConnectionIssue {
                    GroupBox {
                        HStack(alignment: .top, spacing: 14) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .uiFont(.title2)
                                .foregroundStyle(SemanticColors.role("dangerText"))
                                .padding(.top, 2)
                            VStack(alignment: .leading, spacing: 6) {
                                Text(ghIssue)
                                    .uiFont(.headline)
                                    .foregroundStyle(SemanticColors.role("dangerText"))
                                if let ghGuide = githubConnectionGuide {
                                    Text(ghGuide)
                                        .uiFont(.callout)
                                        .foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                HStack(spacing: 10) {
                                    Button {
                                        showPage(.ai)
                                    } label: {
                                        Label(english ? "Open AI / Token Settings" : "AI・GitHub トークン設定を開く", systemImage: "key.fill")
                                    }
                                    .buttonStyle(.borderedProminent)
                                    Button {
                                        showPage(.system)
                                    } label: {
                                        Label(english ? "Check GitHub CLI" : "実行環境・GitHub CLI を確認", systemImage: "wrench.and.screwdriver")
                                    }
                                    .buttonStyle(.bordered)
                                    Button {
                                        Task { await refreshGithubHealthStatus() }
                                    } label: {
                                        if checkingGithubHealth {
                                            ProgressView().controlSize(.small)
                                        } else {
                                            Label(english ? "Retry" : "接続を再確認", systemImage: "arrow.clockwise")
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    .disabled(checkingGithubHealth)
                                }
                                .padding(.top, 4)
                            }
                            Spacer(minLength: 0)
                        }
                        .padding(14)
                    }
                }


                let p0Total = aspmRepos.reduce(0) { $0 + $1.p0 }
                let p1Total = aspmRepos.reduce(0) { $0 + $1.p1 }
                let p2Total = aspmRepos.reduce(0) { $0 + $1.p2 }
                let p3Total = aspmRepos.reduce(0) { $0 + $1.p3 }
                let totalFindings = aspmRepos.isEmpty
                    ? allRepos.reduce(0) { $0 + $1.findings }
                    : (p0Total + p1Total + p2Total + p3Total)
                let highRiskRepos = allRepos.filter { severityRank($0.severity) >= 4 }
                let repoLatestAnalyzed = allRepos.compactMap { formattedAnalysisDate($0.analyzedAt) }
                let syncLatestAnalyzed = formattedAnalysisDate(lastCompletedSyncAt)
                let latestAnalyzed = (repoLatestAnalyzed + (syncLatestAnalyzed.map { [$0] } ?? [])).max()

                if dashboardLayoutStyle == "simple" {
                    SimpleDashboardView(
                        snapshot: buildSimpleDashboardSnapshot(allRepos: allRepos, latestAnalyzed: latestAnalyzed ?? ""),
                        english: english,
                        actions: SimpleDashboardActions(
                            onCheckLatest: {
                                Task { await reloadAndAnalyzeRepositories(force: false) }
                            },
                            onAddRepository: {
                                addRepoError = nil
                                showAddRepoSheet = true
                            },
                            onOpenReportStudio: {
                                showClientReportStudio = true
                            },
                            onCopyAndRequestGroup: { findings, friendlyCategoryJa, friendlyCategoryEn in
                                await copyAndRequestSimpleGroup(
                                    findings: findings,
                                    friendlyCategoryJa: friendlyCategoryJa,
                                    friendlyCategoryEn: friendlyCategoryEn
                                )
                            },
                            onOpenDetails: { tier, repoId, title in
                                openDrilldown(tier: tier, diagramId: repoId, title: title)
                            },
                            onOpenTracker: {
                                showRemediationTrackerSheet = true
                            }
                        )
                    )
                } else if dashboardLayoutStyle == "executive" {
                    ExecutiveDashboardView(
                        snapshot: buildExecutiveDashboardSnapshot(allRepos: allRepos, latestAnalyzed: latestAnalyzed ?? ""),
                        english: english,
                        selectedRangeRaw: $riskTrendRangeRaw,
                        selectedChartMode: $riskTrendChartMode,
                        monitorScope: $monitorScope,
                        actions: ExecutiveDashboardActions(
                            onOpenTier: { tier, repoId, title in
                                openDrilldown(tier: tier, diagramId: repoId, title: title)
                            },
                            onOpenRepo: { repoId in
                                selection = ["repo:\(repoId)"]
                                coordinator.page = .audit
                                coordinator.send("repository", value: repoId)
                                coordinator.send("page", value: WorkspacePage.audit.command)
                            },
                            onOpenRemediationTracker: {
                                showRemediationTrackerSheet = true
                            },
                            onTriggerMonitorCheck: {
                                Task { await triggerMonitorCheckNow() }
                            },
                            onUpdateMonitorConfig: { enabled, intervalSec in
                                monitorEnabled = enabled
                                monitorIntervalSec = intervalSec
                                Task { await updateMonitorConfig(enabled: enabled, intervalSec: intervalSec) }
                            },
                            onOpenAuditList: {
                                showPage(.audit)
                            },
                            onSwitchToClassic: { targetTab in
                                if let tab = targetTab {
                                    dashboardDetailTab = tab
                                }
                                dashboardLayoutStyle = "classic"
                            }
                        )
                    )
                } else {
                ForEach(orderedDashboardSections, id: \.self) { sectionId in
                    switch sectionId {
                    case "kpi":
                        dashboardSectionWrapper(id: "kpi", title: english ? "Security KPI & Trend" : "セキュリティKPI・推移トレンド") {
                            HStack(spacing: 8) {
                                if let copyStatus = highRiskCopyStatus {
                                    Text(copyStatus)
                                        .uiFont(.caption.weight(.semibold))
                                        .foregroundStyle(SemanticColors.role("successText"))
                                }
                                if !highRiskRepos.isEmpty {
                                    Button {
                                        Task { await copyHighRiskReport() }
                                    } label: {
                                        if copyingHighRiskReport {
                                            HStack(spacing: 6) {
                                                ProgressView().controlSize(.small)
                                                Text(english ? "Preparing…" : "作成中…")
                                            }
                                        } else {
                                            Label(
                                                english ? "Copy High-Risk" : "重大・高リスクを一括コピー",
                                                systemImage: "doc.on.doc"
                                            )
                                        }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.small)
                                    .disabled(copyingHighRiskReport || !backend.isReady)
                                }

                                if !repositories.isEmpty {
                                    Button {
                                        clientReportStudioInitialRepo = ""
                                        showClientReportStudio = true
                                    } label: {
                                        Label(
                                            english ? "Client Report" : "顧客提出レポート",
                                            systemImage: "doc.richtext"
                                        )
                                        .foregroundStyle(.primary)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                    .disabled(!backend.isReady)

                                    Menu {
                                        Button {
                                            Task { await exportMaskedFindings(format: "csv") }
                                        } label: {
                                            Label(english ? "Masked CSV (All Findings)" : "マスク済み CSV（全件）", systemImage: "tablecells")
                                        }
                                        Button {
                                            Task { await exportMaskedFindings(format: "json") }
                                        } label: {
                                            Label(english ? "Masked JSON (All Findings + Counts)" : "マスク済み JSON（全件・内訳付）", systemImage: "curlybraces")
                                        }
                                    } label: {
                                        Label(
                                            english ? "Export" : "データ出力",
                                            systemImage: "square.and.arrow.up"
                                        )
                                        .foregroundStyle(.primary)
                                    }
                                    .menuStyle(.borderedButton)
                                    .controlSize(.small)
                                    .fixedSize()
                                    .disabled(copyingHighRiskReport || !backend.isReady)
                                }
                            }
                        } content: {
                            let p01Total = p0Total + p1Total
                            let grandTotal = max(1, p0Total + p1Total + p2Total + p3Total)
                            let p0Requested = remediationRequests.values.filter { $0.status == "requested" && $0.tier == "P0" }.count
                            let p1Requested = remediationRequests.values.filter { $0.status == "requested" && $0.tier == "P1" }.count
                            let liveOrgRisk = aspmRepos.isEmpty ? nil : Int((Double(aspmRepos.reduce(0) { $0 + $1.riskScore }) / Double(aspmRepos.count)).rounded())
                            let tierHistoryPts = Array(aspmHistory.filter { $0.orgP0Count != nil && $0.orgP1Count != nil }.suffix(20))
                            let p0Dated = buildOrgDatedPoints(tierHistoryPts, keyPath: \.orgP0Count, live: p0Total, tag: "org-p0")
                            let p1Dated = buildOrgDatedPoints(tierHistoryPts, keyPath: \.orgP1Count, live: p1Total, tag: "org-p1")
                            let p2Dated = buildOrgDatedPoints(tierHistoryPts, keyPath: \.orgP2Count, live: p2Total, tag: "org-p2")
                            let p3Dated = buildOrgDatedPoints(tierHistoryPts, keyPath: \.orgP3Count, live: p3Total, tag: "org-p3")
                            let p0Series = p0Dated.map(\.value)
                            let p1Series = p1Dated.map(\.value)
                            let p2Series = p2Dated.map(\.value)
                            let p3Series = p3Dated.map(\.value)

                            VStack(alignment: .leading, spacing: 10) {
                                HStack(spacing: 12) {
                                    Button { showPage(.audit) } label: {
                                        Label(
                                            english ? "\(allRepos.count) repos" : "\(allRepos.count) リポジトリ",
                                            systemImage: "folder.fill"
                                        )
                                        .uiFont(.caption.weight(.medium))
                                        .foregroundStyle(.primary)
                                    }
                                    .buttonStyle(.plain)

                                    Text("·").foregroundStyle(.tertiary)

                                    Button {
                                        openDrilldown(tier: nil, title: english ? "All Findings" : "全リポジトリの指摘一覧")
                                    } label: {
                                        Text(english ? "Total: \(totalFindings) findings" : "総指摘: \(totalFindings)件")
                                            .uiFont(.caption.monospacedDigit().weight(.medium))
                                            .foregroundStyle(.primary)
                                    }
                                    .buttonStyle(.plain)

                                    Text("·").foregroundStyle(.tertiary)

                                    Button {
                                        openDrilldown(tier: "HIGH_CRIT", title: english ? "Critical / High Findings (P0 / P1)" : "重大・高リスク指摘（P0 / P1）")
                                    } label: {
                                        Text(
                                            english
                                                ? "P0/P1 Priority: \(p01Total) (\(highRiskRepos.count) repos)"
                                                : "要優先対応（P0/P1）: \(p01Total)件 · \(highRiskRepos.count)リポジトリ"
                                        )
                                        .uiFont(.caption.monospacedDigit().weight(.semibold))
                                        .foregroundStyle(p01Total > 0 ? SemanticColors.role("dangerText") : SemanticColors.role("successText"))
                                    }
                                    .buttonStyle(.plain)

                                    if let liveRisk = liveOrgRisk {
                                        Text("·").foregroundStyle(.tertiary)
                                        Text("Risk \(liveRisk)/100")
                                            .uiFont(.caption.monospacedDigit().weight(.semibold))
                                            .foregroundStyle(riskScoreColor(liveRisk))
                                    }

                                    Spacer(minLength: 8)

                                    if let latest = latestAnalyzed {
                                        Label(
                                            english ? "Updated \(latest)" : "最終解析 \(latest)",
                                            systemImage: "clock"
                                        )
                                        .uiFont(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                    }

                                    if aspmHistory.filter({ $0.orgRiskScore != nil }).count >= 1 || !aspmRepos.isEmpty {
                                        Text(english ? "Sparklines: Last 20 scans" : "ミニグラフ: 直近20回")
                                            .uiFont(.caption2)
                                            .foregroundStyle(.tertiary)
                                        Button {
                                            withAnimation(.easeInOut(duration: 0.16)) {
                                                showDetailedTrendChart.toggle()
                                            }
                                        } label: {
                                            HStack(spacing: 4) {
                                                Image(systemName: "chart.xyaxis.line")
                                                Text(english ? (showDetailedTrendChart ? "Hide Trend" : "Trend Detail") : (showDetailedTrendChart ? "推移を閉じる" : "推移詳細"))
                                                Image(systemName: showDetailedTrendChart ? "chevron.up" : "chevron.down")
                                                    .uiFont(.system(size: 9))
                                            }
                                            .foregroundStyle(showDetailedTrendChart ? Color.accentColor : .primary)
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    }
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 8)
                                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                                .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.45)))

                                LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                                    priorityHeroCard(
                                        tier: "P0",
                                        title: english ? "Critical (Immediate)" : "緊急対応",
                                        count: p0Total,
                                        sharePct: Double(p0Total) / Double(grandTotal) * 100.0,
                                        subtitle: english ? "Secrets / Malware" : "シークレット漏洩 / マルウェア",
                                        statusBadge: p0Total > 0
                                            ? (p0Requested >= p0Total
                                                ? (english ? "✓ All requested" : "✓ 全件依頼済")
                                                : (english ? "\(max(0, p0Total - p0Requested)) unrequested" : "未依頼 \(max(0, p0Total - p0Requested))件"))
                                            : nil,
                                        statusIsPositive: p0Total > 0 && p0Requested >= p0Total,
                                        symbol: "flame.fill",
                                        accent: SemanticColors.tierAccent("P0"),
                                        textTint: SemanticColors.tierColor("P0"),
                                        trendSeries: p0Series,
                                        datedTrend: p0Dated
                                    ) {
                                        openDrilldown(tier: "P0", title: english ? "P0 Critical Findings" : "P0 緊急対応一覧（シークレット・マルウェア）")
                                    }
                                    priorityHeroCard(
                                        tier: "P1",
                                        title: english ? "High (This Week)" : "最優先",
                                        count: p1Total,
                                        sharePct: Double(p1Total) / Double(grandTotal) * 100.0,
                                        subtitle: english ? "KEV / RCE / Auth Bypass" : "KEV / RCE / 認証バイパス",
                                        statusBadge: p1Total > 0
                                            ? (p1Requested >= p1Total
                                                ? (english ? "✓ All requested" : "✓ 全件依頼済")
                                                : (p1Requested > 0
                                                    ? (english ? "\(p1Requested) requested" : "依頼済 \(p1Requested)件")
                                                    : (english ? "\(p1Total) unrequested" : "未依頼 \(p1Total)件")))
                                            : nil,
                                        statusIsPositive: p1Total > 0 && p1Requested >= p1Total,
                                        symbol: "exclamationmark.triangle.fill",
                                        accent: SemanticColors.tierAccent("P1"),
                                        textTint: SemanticColors.tierColor("P1"),
                                        trendSeries: p1Series,
                                        datedTrend: p1Dated
                                    ) {
                                        openDrilldown(tier: "P1", title: english ? "P1 High Findings" : "P1 最優先対応一覧（KEV / RCE 等）")
                                    }
                                    priorityHeroCard(
                                        tier: "P2",
                                        title: english ? "Planned" : "計画対応",
                                        count: p2Total,
                                        sharePct: Double(p2Total) / Double(grandTotal) * 100.0,
                                        subtitle: english ? "CI/CD / IaC / License" : "CI/CD / IaC / ライセンス",
                                        statusBadge: nil,
                                        statusIsPositive: false,
                                        symbol: "wrench.and.screwdriver.fill",
                                        accent: SemanticColors.tierAccent("P2"),
                                        textTint: SemanticColors.tierColor("P2"),
                                        trendSeries: p2Series,
                                        datedTrend: p2Dated
                                    ) {
                                        openDrilldown(tier: "P2", title: english ? "P2 Planned Findings" : "P2 計画対応一覧")
                                    }
                                    priorityHeroCard(
                                        tier: "P3",
                                        title: english ? "Backlog" : "低優先",
                                        count: p3Total,
                                        sharePct: Double(p3Total) / Double(grandTotal) * 100.0,
                                        subtitle: english ? "Dev tools / Revoked" : "開発ツール / 失効済み等",
                                        statusBadge: nil,
                                        statusIsPositive: false,
                                        symbol: "tray.full.fill",
                                        accent: SemanticColors.tierAccent("P3"),
                                        textTint: SemanticColors.tierColor("P3"),
                                        trendSeries: p3Series,
                                        datedTrend: p3Dated
                                    ) {
                                        openDrilldown(tier: "P3", title: english ? "P3 Backlog Findings" : "P3 低優先バックログ一覧")
                                    }
                                }

                                GeometryReader { geo in
                                    let w = max(1, geo.size.width)
                                    let p0W = p0Total > 0 ? max(4, w * CGFloat(p0Total) / CGFloat(grandTotal)) : 0
                                    let p1W = p1Total > 0 ? max(4, w * CGFloat(p1Total) / CGFloat(grandTotal)) : 0
                                    let p2W = p2Total > 0 ? max(4, w * CGFloat(p2Total) / CGFloat(grandTotal)) : 0
                                    let p3W = max(0, w - p0W - p1W - p2W)
                                    HStack(spacing: 1) {
                                        if p0W > 0 { Rectangle().fill(SemanticColors.tierAccent("P0")).frame(width: p0W) }
                                        if p1W > 0 { Rectangle().fill(SemanticColors.tierAccent("P1")).frame(width: p1W) }
                                        if p2W > 0 { Rectangle().fill(SemanticColors.tierAccent("P2").opacity(0.85)).frame(width: p2W) }
                                        if p3W > 0 { Rectangle().fill(SemanticColors.tierAccent("P3").opacity(0.75)).frame(width: p3W) }
                                    }
                                    .clipShape(Capsule())
                                }
                                .frame(height: 5)

                                if showDetailedTrendChart, (aspmHistory.filter({ $0.orgRiskScore != nil }).count >= 1 || !aspmRepos.isEmpty) {
                                    riskTrendChartCard()
                                }
                            }
                        }

                    case "details":
                        VStack(alignment: .leading, spacing: 12) {
                            let latestCommitShortTime: String = {
                                var latest = ""
                                for r in allRepos {
                                    if let t = formattedAnalysisDate(r.updatedAt), t > latest { latest = t }
                                }
                                for u in monitorUpdates {
                                    if let t = formattedAnalysisDate(u.committedAt), t > latest { latest = t }
                                }
                                // Format "2026/12/02 04:08" -> "12/02 04:08"
                                if latest.count >= 16, latest.dropFirst(4).first == "/" {
                                    return String(latest.dropFirst(5).prefix(11))
                                }
                                return latest
                            }()
                            let remediationBadgeText = remediationRequestedCount > 0 ? "\(remediationRequestedCount)" : ""
                            let latestDbUpdateShortTime: String = {
                                let candidates = [vulnDbFeedAt, vulnDbTrivyAt, engineYaraUpdatedAt].filter { !$0.isEmpty }
                                guard let latest = candidates.max() else { return "" }
                                if latest.count >= 16, latest.dropFirst(4).first == "/" {
                                    return String(latest.dropFirst(5).prefix(11))
                                }
                                return latest
                            }()
                            let threatTabBadge: String = {
                                let upd = latestDbUpdateShortTime.isEmpty
                                    ? ""
                                    : (english ? "Updated: \(latestDbUpdateShortTime)" : "更新: \(latestDbUpdateShortTime)")
                                if threatFeedMatchedCount > 0 {
                                    return upd.isEmpty
                                        ? "\(threatFeedMatchedCount)"
                                        : "\(threatFeedMatchedCount) · \(upd)"
                                }
                                return upd
                            }()
                            let detailTabs: [(id: String, title: String, symbol: String, badge: String, alert: Bool)] = [
                                (
                                    id: "monitor",
                                    title: english ? "Commit Monitor" : "コミット監視",
                                    symbol: "arrow.triangle.2.circlepath",
                                    badge: !latestCommitShortTime.isEmpty
                                        ? (english ? "Latest: \(latestCommitShortTime)" : "最終: \(latestCommitShortTime)")
                                        : (monitorUpdates.isEmpty ? "" : "\(monitorUpdates.count)"),
                                    alert: false
                                ),
                                (
                                    id: "remediation",
                                    title: english ? "Remediation" : "修正依頼管理",
                                    symbol: "paperplane.circle.fill",
                                    badge: remediationBadgeText,
                                    alert: remediationRequestedCount > 0
                                ),
                                (
                                    id: "threat",
                                    title: english ? "Audit Engines" : "監査エンジン",
                                    symbol: "shield.lefthalf.filled",
                                    badge: threatTabBadge,
                                    alert: threatFeedMatchedCount > 0
                                ),
                            ]

                            VStack(spacing: 0) {
                                HStack(alignment: .bottom, spacing: 6) {
                                    ForEach(detailTabs, id: \.id) { tab in
                                        let isSelected = dashboardDetailTab == tab.id
                                        Button {
                                            withAnimation(.easeInOut(duration: 0.14)) {
                                                dashboardDetailTab = tab.id
                                            }
                                        } label: {
                                            VStack(spacing: 0) {
                                                HStack(spacing: 6) {
                                                    Image(systemName: tab.symbol)
                                                        .uiFont(.caption.weight(.semibold))
                                                        .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                                                    Text(tab.title)
                                                        .uiFont(.subheadline.weight(isSelected ? .semibold : .medium))
                                                        .foregroundStyle(isSelected ? Color.primary : Color.secondary)
                                                    if !tab.badge.isEmpty {
                                                        Text(tab.badge)
                                                            .uiFont(.caption2.monospacedDigit().bold())
                                                            .padding(.horizontal, 6)
                                                            .padding(.vertical, 1)
                                                            .background(
                                                                (tab.alert
                                                                    ? SemanticColors.role("dangerText")
                                                                    : (isSelected ? Color.accentColor : Color.secondary)
                                                                ).opacity(isSelected ? 0.22 : 0.15),
                                                                in: Capsule()
                                                            )
                                                            .foregroundStyle(
                                                                tab.alert
                                                                    ? SemanticColors.role("dangerText")
                                                                    : (isSelected ? Color.accentColor : Color.secondary)
                                                            )
                                                    }
                                                }
                                                .padding(.horizontal, 14)
                                                .padding(.vertical, 9)
                                                .background(
                                                    isSelected
                                                        ? Color.accentColor.opacity(0.12)
                                                        : Color(nsColor: .controlBackgroundColor).opacity(0.55),
                                                    in: UnevenRoundedRectangle(
                                                        topLeadingRadius: 8,
                                                        bottomLeadingRadius: 0,
                                                        bottomTrailingRadius: 0,
                                                        topTrailingRadius: 8
                                                    )
                                                )
                                                .overlay(
                                                    UnevenRoundedRectangle(
                                                        topLeadingRadius: 8,
                                                        bottomLeadingRadius: 0,
                                                        bottomTrailingRadius: 0,
                                                        topTrailingRadius: 8
                                                    )
                                                    .stroke(
                                                        isSelected ? Color.accentColor.opacity(0.45) : Color.secondary.opacity(0.22),
                                                        lineWidth: 1
                                                    )
                                                )

                                                Rectangle()
                                                    .fill(isSelected ? Color.accentColor : Color.clear)
                                                    .frame(height: 2.5)
                                            }
                                            .contentShape(Rectangle())
                                        }
                                        .buttonStyle(.plain)
                                    }

                                    Spacer(minLength: 8)

                                    if dashboardDetailTab == "threat" {
                                        HStack(spacing: 8) {
                                            if !auditDbUpdateNotice.isEmpty {
                                                Text(auditDbUpdateNotice)
                                                    .uiFont(.caption2.weight(.semibold))
                                                    .foregroundStyle(SemanticColors.role("successText"))
                                                    .lineLimit(1)
                                            }
                                            Button {
                                                Task { await updateAllFeedsAndDatabases() }
                                            } label: {
                                                if loadingThreatFeed || updatingAuditTarget != nil {
                                                    HStack(spacing: 5) {
                                                        ProgressView().controlSize(.small)
                                                        Text(english ? "Updating…" : "更新中…")
                                                    }
                                                } else {
                                                    Label(english ? "Update All" : "すべて一括更新", systemImage: "arrow.clockwise")
                                                        .lineLimit(1)
                                                        .foregroundStyle(.primary)
                                                }
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)
                                            .fixedSize(horizontal: true, vertical: false)
                                            .disabled(loadingThreatFeed || updatingAuditTarget != nil || !backend.isReady)
                                        }
                                        .padding(.bottom, 6)
                                    }
                                }
                                Divider()
                            }

                            switch dashboardDetailTab {
                            case "monitor":
                                if !allRepos.isEmpty {
                                    VStack(alignment: .leading, spacing: 10) {
                                        commitMonitorBar()
                                        if !monitorUpdates.isEmpty {
                                            monitorUpdatesCard()
                                        }
                                    }
                                } else {
                                    ContentUnavailableView(
                                        english ? "No repositories monitored yet" : "監視対象のリポジトリはまだありません",
                                        systemImage: "arrow.triangle.2.circlepath",
                                        description: Text(english ? "Add a repository to enable automatic commit monitoring." : "リポジトリを追加すると新着コミット監視が有効になります。")
                                    )
                                }

                            case "threat":
                                VStack(alignment: .leading, spacing: 12) {
                                    threatFeedCard()
                                    activeEnginesGrid()
                                }

                            default:
                                VStack(alignment: .leading, spacing: 10) {
                                    if remediationRequestedCount > 0 || remediationResolvedCount > 0 {
                                        remediationTrackerSummaryBar()
                                    }
                                    if !revocationChecks.isEmpty {
                                        revocationChecklistCard()
                                    }
                                    if remediationRequestedCount == 0 && remediationResolvedCount == 0 && revocationChecks.isEmpty {
                                        HStack(spacing: 10) {
                                            Image(systemName: "checkmark.shield.fill")
                                                .foregroundStyle(SemanticColors.role("successText"))
                                            Text(english ? "No active remediation requests or pending key revocations." : "現在、対応待ちの修正依頼や未確認のキー失効はありません。")
                                                .uiFont(.caption)
                                                .foregroundStyle(.secondary)
                                        }
                                        .padding(14)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(.separator.opacity(0.45)))
                                    }
                                }
                            }
                        }

                    case "aspm":
                        if !aspmRepos.isEmpty {
                            dashboardSectionWrapper(id: "aspm", title: english ? "ASPM Portfolio & Coverage Matrix" : "ASPM 組織ポートフォリオ & 資産カバレッジ") {
                                HStack(spacing: 10) {
                                    Button {
                                        showAspmLegend.toggle()
                                    } label: {
                                        Label(english ? "Legend" : "見方", systemImage: "questionmark.circle")
                                    }
                                    .buttonStyle(.borderless)
                                    .uiFont(.caption)
                                    .popover(isPresented: $showAspmLegend, arrowEdge: .top) {
                                        VStack(alignment: .leading, spacing: 8) {
                                            Text(english ? "ASPM Portfolio Guide" : "ASPM ポートフォリオの見方")
                                                .uiFont(.headline)
                                            Text(english
                                                ? "• Gate: 🔴 BLOCK (unresolved P0 / Tier1 KEV) · 🟡 WARN (P1) · 🟢 PASS (criteria met) · UNKNOWN (incomplete)\n• Tier: Business criticality weight (Tier 1 Prod 1.5x / Tier 2 Internal 1.0x / Tier 3 Demo 0.5x)\n• Risk 0–100: Higher = riskier (P0–P3 × Tier × Public visibility)\n• Domains: Sec (Secrets) · SCA (Deps) · SAST (Code) · CI (Actions) · IaC (Infra) · GH (Repo Posture)\n• Status: ✅ Clean · ⚠️ Issues · ⬜ Unscanned (Blind Spot) · ➖ N/A"
                                                : "• ゲート: 🔴 BLOCK (P0/本番KEV残存) · 🟡 WARN (P1残存) · 🟢 PASS (基準内) · UNKNOWN (判定保留)\n• Tier: 業務重要度重み (Tier 1 本番 1.5x / Tier 2 社内 1.0x / Tier 3 デモ 0.5x)\n• Risk 0–100: 高いほど危険 (P0〜P3 × Tier × 公開設定)\n• 6領域: Sec=鍵 · SCA=依存 · SAST=静的解析 · CI=Actions · IaC=構成 · GH=GitHub設定\n• 状態: ✅問題なし · ⚠️指摘あり · ⬜未検査 (Blind Spot) · ➖対象外")
                                                .uiFont(.caption)
                                                .fixedSize(horizontal: false, vertical: true)
                                        }
                                        .padding(14)
                                        .frame(width: 440)
                                    }
                                    Button {
                                        Task { await refreshAspmPortfolio() }
                                    } label: {
                                        Label(english ? "Refresh" : "更新", systemImage: "arrow.clockwise")
                                    }
                                    .buttonStyle(.borderless)
                                    .uiFont(.caption)
                                }
                            } content: {
                                VStack(alignment: .leading, spacing: 8) {
                                    Text(
                                        english
                                            ? "🔴 BLOCK (P0) · 🟡 WARN (P1) · 🟢 PASS  |  Sec=Secrets · SCA=Deps · SAST=Code · CI=Actions · IaC=Infra · GH=Posture  |  ✅ Clean  ⚠️ Issues  ⬜ Unscanned  ➖ N/A"
                                            : "🔴 BLOCK (P0) · 🟡 WARN (P1) · 🟢 PASS  ｜  Sec=鍵 · SCA=依存 · SAST=静的 · CI=Actions · IaC=構成 · GH=設定  ｜  ✅検出なし  ⚠️指摘  ⬜未検査  ➖対象外"
                                    )
                                    .uiFont(.caption2)
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(Color(nsColor: .controlBackgroundColor).opacity(0.6), in: RoundedRectangle(cornerRadius: 6))
                                    VStack(spacing: 6) {
                                        ForEach(aspmRepos.prefix(8)) { item in
                                            Button {
                                                selection = ["repo:\(item.id)"]
                                            } label: {
                                                HStack(spacing: 10) {
                                                    Text(item.gateEmoji + " " + item.releaseGate)
                                                        .uiFont(.caption.weight(.bold))
                                                        .padding(.horizontal, 6)
                                                        .padding(.vertical, 2)
                                                        .background(item.gateColor.opacity(0.15), in: Capsule())
                                                        .foregroundStyle(item.gateColor)
                                                    Text(item.repo)
                                                        .uiFont(.subheadline.weight(.semibold))
                                                        .lineLimit(1)
                                                    Text(item.criticalityLabel(english: english))
                                                        .uiFont(.caption2)
                                                        .foregroundStyle(.secondary)
                                                    Spacer()
                                                    Text("Risk \(item.riskScore)/100")
                                                        .uiFont(.caption.monospacedDigit().weight(.semibold))
                                                        .foregroundStyle(riskScoreColor(item.riskScore))
                                                    Text(item.coverageCompact)
                                                        .uiFont(.caption2.monospaced())
                                                        .foregroundStyle(.secondary)
                                                }
                                                .padding(.horizontal, 12)
                                                .padding(.vertical, 8)
                                                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                                                .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.4)))
                                            }
                                            .buttonStyle(.plain)
                                            .help(item.gateReasons.joined(separator: " / "))
                                        }
                                    }
                                }
                            }
                        }

                    case "audit_scope":
                        dashboardSectionWrapper(id: "audit_scope", title: english ? "What RepoAUDT Audits" : "実施する監査内容") {
                            EmptyView()
                        } content: {
                            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 12) {
                                auditScopeItem(
                                    title: english ? "Dependencies, Malware & Supply-Chain (OSV + Trivy)" : "依存関係・マルウェア・サプライチェーン（OSV + Trivy）",
                                    summary: english
                                        ? "Detects CVEs (KEV/EPSS), MAL-* malware, suspicious npm install scripts, EOL runtimes, AGPL/GPL licenses, and exports CycloneDX SBOMs."
                                        : "既知 CVE（KEV/EPSS）、MAL-* マルウェア、不審な preinstall/postinstall、ランタイム EOL、AGPL/GPL ライセンスを検出し、CycloneDX SBOM を出力します。",
                                    symbol: "shippingbox.fill",
                                    tint: SemanticColors.role("dangerText")
                                )
                                auditScopeItem(
                                    title: english ? "SAST, Web Config & IaC (Semgrep + Ruff + Trivy + Hadolint)" : "ソースコード・Web設定・IaC（Semgrep + Ruff + Trivy + Hadolint）",
                                    summary: english
                                        ? "Audits SQLi/XSS, risky CORS & Next.js config, Terraform & Dockerfile (Hadolint), plus structured Why/How/Verify AI patches."
                                        : "SQLi/XSS・危険な CORS・Next.js 設定ミス、Terraform / Dockerfile（Hadolint）設定監査、Why/How/Verify 構造化パッチ提案を行います。",
                                    symbol: "magnifyingglass.circle.fill",
                                    tint: SemanticColors.role("warningText")
                                )
                                auditScopeItem(
                                    title: english ? "Secrets, Git History & Revocation (Gitleaks + TruffleHog)" : "シークレット・Git履歴＆失効確認（Gitleaks + TruffleHog）",
                                    summary: english
                                        ? "Scans HEAD, Git history, and keystores with 800+ masked detectors (filtering public client keys), automatic Git history persistence checks, and opt-in AWS/OpenAI/GitHub revocation checks."
                                        : "最新ファイル＋Git 履歴・キーストア露出を 800+ 検出器でマスク検出（公開キー除外）。修正後の Git 履歴残存の自動判定と、手動ボタンでの AWS/OpenAI/GitHub 失効確認に対応します。",
                                    symbol: "key.fill",
                                    tint: SemanticColors.role("actionText")
                                )
                                auditScopeItem(
                                    title: english ? "CI/CD, GitHub Posture & ASPM Gate (zizmor + ASPM)" : "GitHub Actions・Posture・ASPM ゲート（zizmor + ASPM）",
                                    summary: english
                                        ? "Audits workflow permissions/injections, repo visibility/branch protection, criticality Risk Score, and PASS/WARN/BLOCK gates."
                                        : "ワークフロー権限・インジェクション、リポジトリ保護設定、重要度加重 Risk Score と PASS/WARN/BLOCK ゲートを評価します。",
                                    symbol: "gearshape.2.fill",
                                    tint: SemanticColors.role("infoText")
                                )
                                auditScopeItem(
                                    title: english ? "AI Second Opinion & Finding Deduplication" : "AI セカンドオピニオン & 指摘重複マージ",
                                    summary: english
                                        ? "Cross-checks findings with redacted source context using secondary AI (Claude/Gemini/Codex), merges overlapping AI + static (OSV/Actions) alerts, and provides per-repo AI Chat."
                                        : "マスク済みコード文脈を添えてセカンド AI（Claude/Gemini/Codex）で過検知を検証。AI 監査と OSV/Actions 静的解析の重複を統合し、リポジトリ別の AI 相談も行えます。",
                                    symbol: "sparkles",
                                    tint: Color.purple
                                )
                                auditScopeItem(
                                    title: english ? "Auto Commit Monitor & Remediation Tracker (launchd)" : "新着コミット自動監視 & 修正トラッカー（launchd 常駐）",
                                    summary: english
                                        ? "Continuously re-audits new commits even when the app is closed, tracks Risk Score trends, and auto-detects when Slack/Issue-requested P0/P1 findings are resolved."
                                        : "アプリ未起動時も新着コミットを検知して自動再監査。リスクスコア推移を記録し、Slack / Issue で修正依頼した P0/P1 指摘の解消を自動追跡します。",
                                    symbol: "arrow.triangle.2.circlepath.circle.fill",
                                    tint: Color.green
                                )
                            }
                        }

                    default:
                        EmptyView()
                    }
                }
                }
            }
            .padding(.top, 14)
            .padding(.horizontal, 28)
            .padding(.bottom, 28)
            .frame(maxWidth: dashboardLayoutStyle == "simple" ? 920 : (dashboardLayoutStyle == "executive" ? 1240 : 1100), alignment: .leading)
            .frame(maxWidth: .infinity)
        }
    }

    private func refreshSimpleActionableFindings() async {
        guard backend.isReady else { return }
        guard let state = try? await requestJSON("/api/state"),
              let diagrams = state["diagrams"] as? [[String: Any]] else { return }
        var collected: [SimpleActionFinding] = []
        for d in diagrams {
            if (d["is_root"] as? Bool) == true { continue }
            let did = (d["id"] as? String) ?? ""
            let repoName = (d["repo"] as? String) ?? (d["github_url"] as? String) ?? "Repository"
            let cr = d["coderabbit"] as? [String: Any]
            let actions = cr?["action_items"] as? [[String: Any]] ?? []
            var seen = Set<String>()
            for it in actions {
                if (it["suppressed"] as? Bool) == true { continue }
                let t = ((it["priority_tier"] as? String) ?? "P2").uppercased()
                guard t == "P0" || t == "P1" else { continue }
                let titleStr = (it["title"] as? String) ?? ""
                let fileStr = ((it["file"] as? String) ?? "").components(separatedBy: " (Target:").first ?? ""
                let fp = (it["fingerprint"] as? String) ?? ""
                let key = "\(did)|\(titleStr)|\(fileStr)"
                if seen.contains(key) { continue }
                seen.insert(key)
                collected.append(SimpleActionFinding(
                    id: key,
                    diagramId: did,
                    repoName: repoName,
                    tier: t,
                    title: titleStr,
                    file: fileStr,
                    category: (it["category"] as? String) ?? "",
                    ruleId: (it["rule_id"] as? String) ?? "",
                    reason: (it["priority_reason"] as? String) ?? "",
                    fingerprint: fp,
                    indexCode: (it["index_code"] as? String) ?? "",
                    isRequested: false
                ))
            }
        }
        await MainActor.run {
            simpleActionableFindings = collected
        }
    }

    private func buildSimpleDashboardSnapshot(allRepos: [WorkspaceRepository], latestAnalyzed: String) -> SimpleDashboardSnapshot {
        let simpleRepos: [SimpleRepoSummary] = aspmRepos.map { a in
            let repo = allRepos.first { $0.id == a.id }
            let head = repo.flatMap { lastKnownHead($0) } ?? ""
            let state = AuditPresentation.state(a.sha,head,nil,a.syncFailed,a.incomplete)
            return SimpleRepoSummary(
                id: a.id,
                name: a.repo,
                releaseGate: state != "fresh" && a.releaseGate == "PASS" ? "UNKNOWN" : a.releaseGate,
                p0: a.p0,
                p1: a.p1,
                p2: a.p2,
                p3: a.p3
            )
        }
        let enrichedFindings: [SimpleActionFinding] = simpleActionableFindings.map { f in
            let req = remediationRequests[f.fingerprint]?.status == "requested"
            return SimpleActionFinding(
                id: f.id,
                diagramId: f.diagramId,
                repoName: f.repoName,
                tier: f.tier,
                title: f.title,
                file: f.file,
                category: f.category,
                ruleId: f.ruleId,
                reason: f.reason,
                fingerprint: f.fingerprint,
                indexCode: f.indexCode,
                isRequested: req
            )
        }
        let overdueCount = remediationRequests.values.filter { $0.status == "requested" && $0.elapsedDays >= 3 }.count
        return SimpleDashboardSnapshot(
            repos: simpleRepos,
            actionableFindings: enrichedFindings,
            remediationRequestedCount: remediationRequestedCount,
            remediationOverdueCount: overdueCount,
            remediationResolvedCount: remediationResolvedCount,
            latestCheckedLabel: latestAnalyzed,
            isChecking: monitorChecking,
            isBusyAnalyzing: refreshingList
        )
    }

    private func copyAndRequestSimpleGroup(
        findings: [SimpleActionFinding],
        friendlyCategoryJa: String,
        friendlyCategoryEn: String
    ) async {
        guard !findings.isEmpty else { return }
        let repoName = findings.first?.repoName ?? "Repository"
        let isUrgent = findings.contains { $0.tier.uppercased() == "P0" }
        let urgencyJa = isUrgent ? "【緊急・今すぐ対応】" : "【重要・早めの確認】"
        let urgencyEn = isUrgent ? "[URGENT]" : "[HIGH PRIORITY]"

        var lines: [String] = [
            "\(urgencyJa) セキュリティ修正のご依頼（\(repoName) / \(findings.count)件）",
            "概要: \(friendlyCategoryJa)",
            "",
            "■ 対象箇所（ファイル・行番号）:"
        ]
        for f in findings {
            let loc = f.file.isEmpty ? f.title : f.file
            let code = f.indexCode.isEmpty ? "[\(f.tier)]" : "[\(f.indexCode)]"
            lines.append("- \(code) `\(loc)` — \(f.title)")
        }
        lines.append("")
        lines.append("■ 対応のお願い（チェックリスト）:")
        lines.append("1. 上記ファイル・該当行の内容を確認し、原因を修正してください。")
        if isUrgent {
            lines.append("2. APIキーや認証情報が含まれる場合は、コードから削除した上で必ずキーの再発行・無効化を行ってください。")
            lines.append("3. 修正をプッシュ後、RepoAUDT Mac の再チェックで解消を確認します。")
        } else {
            lines.append("2. 修正をプッシュ後、RepoAUDT Mac の再チェックで解消を確認します。")
        }
        lines.append("")
        lines.append("---")
        lines.append("\(urgencyEn) Security Remediation Request (\(repoName) / \(findings.count) item(s))")
        lines.append("Summary: \(friendlyCategoryEn)")
        lines.append("")
        lines.append("Target Locations (File & Line):")
        for f in findings {
            let loc = f.file.isEmpty ? f.title : f.file
            let code = f.indexCode.isEmpty ? "[\(f.tier)]" : "[\(f.indexCode)]"
            lines.append("- \(code) `\(loc)` — \(f.title)")
        }
        lines.append("")
        lines.append("Action Checklist:")
        lines.append("1. Review the files and line numbers above and remediate the root cause.")
        if isUrgent {
            lines.append("2. If any API keys or credentials are exposed, remove them from the repository and immediately revoke/rotate the compromised keys.")
            lines.append("3. Push the fix and confirm resolution on the next RepoAUDT Mac rescan.")
        } else {
            lines.append("2. Push the fix and confirm resolution on the next RepoAUDT Mac rescan.")
        }

        let text = lines.joined(separator: "\n")
        await MainActor.run {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
        }

        let drilldownItemsToMark: [DrilldownFindingItem] = findings.map { f in
            DrilldownFindingItem(
                id: f.id,
                diagramId: f.diagramId,
                repoName: f.repoName,
                tier: f.tier,
                title: f.title,
                file: f.file,
                reason: f.reason,
                fingerprint: f.fingerprint,
                indexCode: f.indexCode
            )
        }
        await toggleRemediationRequest(items: drilldownItemsToMark, requested: true)
    }

    private func buildExecutiveDashboardSnapshot(allRepos: [WorkspaceRepository], latestAnalyzed: String) -> ExecutiveDashboardSnapshot {
        let repoMap = Dictionary(uniqueKeysWithValues: allRepos.map { ($0.id, $0) })
        let allReqValues = Array(remediationRequests.values)
        let execRepos: [ExecRepoSummary] = aspmRepos.map { a in
            let repoReqs = allReqValues.filter { $0.repo.caseInsensitiveCompare(a.repo) == .orderedSame }
            let repoRevs = revocationChecks.filter { $0.repo.caseInsensitiveCompare(a.repo) == .orderedSame }
            let repo = repoMap[a.id]
            let head = repo.flatMap { lastKnownHead($0) } ?? ""
            let sha = a.sha
            let event = monitorUpdates.first { $0.repo == a.repo && $0.phase != "history" }
            let phase = event.flatMap { $0.newCommit.count >= 7 && head.hasPrefix($0.newCommit) ? $0.phase : nil }
            let state = AuditPresentation.state(sha, head, phase, a.syncFailed, a.incomplete)
            return ExecRepoSummary(
                id: a.id, freshness: state, sha: sha, head: head,
                note: phase == "failed" && state == "failed" ? event.map(eventPhase) ?? "" : "",
                execution: a.coverage,
                activeKeys: repoRevs.filter { !$0.revokedConfirmed && $0.liveCheckStatus == "active" }.count,
                name: a.repo,
                riskScore: a.riskScore,
                releaseGate: state != "fresh" && a.releaseGate == "PASS" ? "UNKNOWN" : a.releaseGate,
                p0: a.p0,
                p1: a.p1,
                p2: a.p2,
                p3: a.p3,
                coverageCompact: a.coverageCompact,
                analyzedAt: repoMap[a.id]?.analyzedAt,
                remediationRequestedCount: repoReqs.filter { $0.status == "requested" }.count,
                remediationOverdueCount: repoReqs.filter { $0.status == "requested" && $0.elapsedDays >= 3 }.count,
                remediationResolvedCount: repoReqs.filter { $0.status == "resolved" }.count,
                pendingRevocationsCount: repoRevs.filter { !$0.revokedConfirmed }.count,
                confirmedRevocationsCount: repoRevs.filter { $0.revokedConfirmed }.count
            )
        }
        let execHistory: [ExecHistoryPoint] = aspmHistory.compactMap { h in
            guard let dt = h.parsedDate else { return nil }
            return ExecHistoryPoint(
                id: h.id,
                repo: h.repo,
                tiers: [h.p0Count,h.p1Count,h.p2Count,h.p3Count],
                totals: [h.orgP0Count,h.orgP1Count,h.orgP2Count,h.orgP3Count].compactMap { $0 },
                recurring: h.recurring,
                date: dt,
                orgRiskScore: h.orgRiskScore ?? h.riskScore,
                orgP0: h.orgP0Count ?? h.p0Count,
                orgP1: h.orgP1Count ?? h.p1Count,
                newCount: h.newCount,
                resolvedCount: h.resolvedCount
            )
        }
        let execUpdates: [ExecCommitEvent] = monitorScope.rows(monitorUpdates).map { u in
            ExecCommitEvent(
                blocked: u.blocked, remaining: u.remaining, revision: u.revision,
                id: u.id,
                repo: u.repo,
                oldCommit: monitorScope == .commits ? "" : u.oldCommit,
                newCommit: u.newCommit,
                timeLabel: eventTimes(u, compact: true),
                relativeLabel: "",
                phaseLabel: eventPhase(u),
                phaseColor: eventColor(u),
                phase: u.phase,
                allTimes: eventTimes(u, compact: false),
                resolvedCount: monitorScope == .commits ? 0 : u.resolvedCount,
                findings: u.findings,
                resolvedFindings: u.resolvedFindings.enumerated().map { idx, rf in
                    ExecResolvedFinding(
                        id: "\(u.id)-\(idx)",
                        title: rf.title,
                        file: rf.file,
                        severity: rf.severity,
                        requiresRevoke: rf.requiresRevoke
                    )
                }
            )
        }
        let overdueCount = allReqValues.filter { $0.status == "requested" && $0.elapsedDays >= 3 }.count
        let pendingRev = revocationChecks.filter { !$0.revokedConfirmed }.count
        let confirmedRev = revocationChecks.filter { $0.revokedConfirmed }.count

        return ExecutiveDashboardSnapshot(
            repos: execRepos,
            history: execHistory,
            recentUpdates: execUpdates,
            totalRecentUpdatesCount: execUpdates.count,
            remediationRequestedCount: remediationRequestedCount,
            remediationOverdueCount: overdueCount,
            remediationResolvedCount: remediationResolvedCount,
            pendingRevocationsCount: pendingRev,
            confirmedRevocationsCount: confirmedRev,
            threatMatchedCount: threatFeedMatchedCount,
            threatTotalCount: threatFeedItems.count,
            latestAnalyzedLabel: latestAnalyzed,
            monitorEnabled: monitorEnabled,
            monitorIntervalSec: monitorIntervalSec,
            monitorChecking: monitorChecking,
            monitorSummary: monitorSummary,
            monitorProgressLabel: monitorProgressLabel,
            monitorCheckTotal: monitorCheckTotal
        )
    }

    private var orderedDashboardSections: [String] {
        let defaults = ["kpi", "details"]
        let parsed = dashboardSectionOrderRaw.split(separator: ",").map(String.init).filter { defaults.contains($0) }
        let missing = defaults.filter { !parsed.contains($0) }
        return parsed + missing
    }

    private func isDashboardSectionCollapsed(_ id: String) -> Bool {
        dashboardCollapsedSectionsRaw.split(separator: ",").map(String.init).contains(id)
    }

    private func toggleDashboardSection(_ id: String) {
        var set = Set(dashboardCollapsedSectionsRaw.split(separator: ",").map(String.init))
        if set.contains(id) {
            set.remove(id)
        } else {
            set.insert(id)
        }
        dashboardCollapsedSectionsRaw = set.sorted().joined(separator: ",")
    }

    private func moveDashboardSection(_ id: String, delta: Int) {
        var order = orderedDashboardSections
        guard let idx = order.firstIndex(of: id) else { return }
        let next = idx + delta
        guard next >= 0 && next < order.count else { return }
        order.swapAt(idx, next)
        dashboardSectionOrderRaw = order.joined(separator: ",")
    }

    @ViewBuilder
    private func dashboardSectionWrapper<Trailing: View, Content: View>(
        id: String,
        title: String,
        @ViewBuilder headerTrailing: () -> Trailing,
        @ViewBuilder content: () -> Content
    ) -> some View {
        let collapsed = isDashboardSectionCollapsed(id)
        let order = orderedDashboardSections
        let idx = order.firstIndex(of: id) ?? 0
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Button {
                    withAnimation(.easeInOut(duration: 0.15)) {
                        toggleDashboardSection(id)
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: collapsed ? "chevron.right" : "chevron.down")
                            .uiFont(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .frame(width: 12)
                        Text(title)
                            .uiFont(.headline)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Spacer(minLength: 8)

                headerTrailing()

                HStack(spacing: 2) {
                    Button {
                        withAnimation(.easeInOut(duration: 0.15)) {
                            moveDashboardSection(id, delta: -1)
                        }
                    } label: {
                        Image(systemName: "arrow.up")
                            .uiFont(.caption2)
                    }
                    .buttonStyle(.borderless)
                    .disabled(idx == 0)
                    .help(english ? "Move section up" : "上へ移動")

                    Button {
                        withAnimation(.easeInOut(duration: 0.15)) {
                            moveDashboardSection(id, delta: 1)
                        }
                    } label: {
                        Image(systemName: "arrow.down")
                            .uiFont(.caption2)
                    }
                    .buttonStyle(.borderless)
                    .disabled(idx >= order.count - 1)
                    .help(english ? "Move section down" : "下へ移動")
                }
                .padding(.leading, 4)
            }

            if !collapsed {
                content()
            }
        }
    }

    @ViewBuilder
    private func auditScopeItem(title: String, summary: String, symbol: String, tint: Color) -> some View {
        GroupBox {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: symbol)
                    .uiFont(.title3)
                    .foregroundStyle(tint)
                    .frame(width: 24)
                    .padding(.top, 2)
                VStack(alignment: .leading, spacing: 4) {
                    Text(title)
                        .uiFont(.subheadline.weight(.semibold))
                    Text(summary)
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(10)
        }
    }

    private func sidebarTierPill(count: Int, color: Color, solid: Bool = false, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text("\(count)")
                .uiFont(.caption2.monospacedDigit().weight(solid ? .bold : .semibold))
                .foregroundStyle(solid ? .white : color)
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(solid ? color : color.opacity(0.18), in: Capsule())
        }
        .buttonStyle(.plain)
    }

    private func riskScoreColor(_ score: Int) -> Color {
        switch score {
        case 80...: return Color(red: 0.92, green: 0.24, blue: 0.28)
        case 50..<80: return .orange
        case 20..<50: return .yellow
        default: return SemanticColors.role("successText")
        }
    }

    @ViewBuilder
    private func riskTrendChartCard() -> some View {
        let p0Total = aspmRepos.reduce(0) { $0 + $1.p0 }
        let p1Total = aspmRepos.reduce(0) { $0 + $1.p1 }
        let p2Total = aspmRepos.reduce(0) { $0 + $1.p2 }
        let p3Total = aspmRepos.reduce(0) { $0 + $1.p3 }
        let allFindingsTotal = p0Total + p1Total + p2Total + p3Total
        let liveOrgAvg = aspmRepos.isEmpty ? 0 : Int((Double(aspmRepos.reduce(0) { $0 + $1.riskScore }) / Double(aspmRepos.count)).rounded())
        let liveP01Pct = allFindingsTotal > 0 ? (Double(p0Total + p1Total) / Double(allFindingsTotal) * 100.0) : 0.0

        let livePoint = AspmHistoryPoint(
            id: "live-now",
            timestamp: "LIVE",
            repo: english ? "Current" : "現在",
            riskScore: liveOrgAvg,
            repoRiskScore: liveOrgAvg,
            orgRiskScore: liveOrgAvg,
            orgP0Count: p0Total,
            orgP1Count: p1Total,
            orgP2Count: p2Total,
            orgP3Count: p3Total,
            orgP01Pct: (liveP01Pct * 10.0).rounded() / 10.0,
            repoDelta: 0,
            p0Count: p0Total,
            p1Count: p1Total,
            newCount: 0,
            resolvedCount: 0
        )

        let selectedRange = RiskTrendRange(rawValue: riskTrendRangeRaw) ?? .oneDay
        let windowEnd = Date()
        let windowStart = windowEnd.addingTimeInterval(-selectedRange.durationSeconds)
        let windowSpan = max(1.0, windowEnd.timeIntervalSince(windowStart))

        let orgHistory = aspmHistory.filter { $0.orgRiskScore != nil }
        let reasonPts = Array(orgHistory.suffix(20))

        let modePts: [AspmHistoryPoint] = {
            let base: [AspmHistoryPoint] = riskTrendChartMode == "risk_score"
                ? orgHistory
                : aspmHistory.filter { $0.orgP0Count != nil && $0.orgP1Count != nil }
            let dated: [(Date, AspmHistoryPoint)] = base.compactMap { pt in
                guard let dt = pt.parsedDate else { return nil }
                return (dt, pt)
            }.sorted { $0.0 < $1.0 }

            var inWindow: [AspmHistoryPoint] = dated.filter { $0.0 >= windowStart }.map(\.1)
            // Carry forward the latest snapshot before windowStart so the line spans from left edge when older history exists
            if let prior = dated.last(where: { $0.0 < windowStart })?.1 {
                let isoFmt = ISO8601DateFormatter()
                let anchored = AspmHistoryPoint(
                    id: "anchor-\(prior.id)",
                    timestamp: isoFmt.string(from: windowStart),
                    repo: prior.repo,
                    riskScore: prior.riskScore,
                    repoRiskScore: prior.repoRiskScore,
                    orgRiskScore: prior.orgRiskScore,
                    orgP0Count: prior.orgP0Count,
                    orgP1Count: prior.orgP1Count,
                    orgP2Count: prior.orgP2Count,
                    orgP3Count: prior.orgP3Count,
                    orgP01Pct: prior.orgP01Pct,
                    repoDelta: 0,
                    p0Count: prior.p0Count,
                    p1Count: prior.p1Count,
                    newCount: 0,
                    resolvedCount: 0
                )
                inWindow.insert(anchored, at: 0)
            }
            if !aspmRepos.isEmpty {
                inWindow.append(livePoint)
            }
            // Downsample gracefully if there are very many snapshots in a long range
            if inWindow.count > 120 {
                let step = Double(inWindow.count - 1) / 119.0
                var sampled: [AspmHistoryPoint] = []
                for i in 0..<120 {
                    let idx = min(inWindow.count - 1, Int((Double(i) * step).rounded()))
                    sampled.append(inWindow[idx])
                }
                return sampled
            }
            return inWindow
        }()

        let xForPoint: (AspmHistoryPoint, Int, CGFloat, CGFloat) -> CGFloat = { pt, idx, pad, usableW in
            if let dt = pt.parsedDate {
                let frac = min(1.0, max(0.0, dt.timeIntervalSince(windowStart) / windowSpan))
                return pad + usableW * CGFloat(frac)
            }
            return pad + usableW * CGFloat(idx) / CGFloat(max(1, modePts.count - 1))
        }

        let latestScore = aspmRepos.isEmpty ? (reasonPts.last?.orgRiskScore ?? 0) : liveOrgAvg
        let latestColor = riskScoreColor(latestScore)
        let prevScorePt = modePts.count >= 2 ? modePts[modePts.count - 2] : nil
        let scoreDelta = prevScorePt.flatMap { p in latestScore - (p.orgRiskScore ?? p.riskScore) } ?? 0
        let totalNew = reasonPts.reduce(0) { $0 + $1.newCount }
        let totalResolved = reasonPts.reduce(0) { $0 + $1.resolvedCount }

        let p0Color = SemanticColors.tierAccent("P0")
        let p1Color = SemanticColors.tierAccent("P1")

        // Axis calculation per mode
        let axisBounds: (Double, Double) = {
            if riskTrendChartMode == "p0p1_count" {
                let vals = modePts.flatMap { [Double($0.orgP0Count ?? 0), Double($0.orgP1Count ?? 0)] }
                let mx = max(vals.max() ?? 10.0, 5.0)
                return (0.0, ceil((mx + max(2.0, mx * 0.15)) / 5.0) * 5.0)
            } else if riskTrendChartMode == "p0p1_pct" {
                let vals = modePts.map { $0.orgP01Pct ?? 0.0 }
                let mx = max(vals.max() ?? 10.0, 5.0)
                return (0.0, min(100.0, ceil((mx + max(2.0, mx * 0.2)) / 5.0) * 5.0))
            } else {
                let vals = modePts.map { Double($0.orgRiskScore ?? $0.riskScore) }
                let mn = vals.min() ?? 0.0
                let mx = vals.max() ?? 100.0
                let lo = max(0.0, min(mn - 4.0, mx - 10.0))
                let hi = min(100.0, max(mx + 4.0, lo + 10.0))
                return (lo, hi)
            }
        }()
        let minAxisD = axisBounds.0
        let maxAxisD = axisBounds.1
        let midAxisD = (minAxisD + maxAxisD) / 2.0
        let axisSpanD = max(1.0, maxAxisD - minAxisD)

        let formatAxis: (Double) -> String = { v in
            if riskTrendChartMode == "p0p1_pct" {
                return "\(Int(v.rounded()))%"
            }
            return "\(Int(v.rounded()))"
        }

        let axisDateFormatter: DateFormatter = {
            let fmt = DateFormatter()
            fmt.dateFormat = selectedRange.axisDateFormat
            return fmt
        }()
        let windowMid = windowStart.addingTimeInterval(windowSpan / 2.0)
        let firstLabel = axisDateFormatter.string(from: windowStart)
        let midLabel = axisDateFormatter.string(from: windowMid)
        let lastLabel = axisDateFormatter.string(from: windowEnd)

        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    if riskTrendChartMode == "p0p1_count" {
                        HStack(spacing: 10) {
                            HStack(spacing: 4) {
                                Circle().fill(p0Color).frame(width: 7, height: 7)
                                Text(english ? "P0 Critical" : "P0 緊急")
                                    .uiFont(.caption2.weight(.semibold))
                                    .foregroundStyle(SemanticColors.tierColor("P0"))
                            }
                            HStack(spacing: 4) {
                                Circle().fill(p1Color).frame(width: 7, height: 7)
                                Text(english ? "P1 High" : "P1 最優先")
                                    .uiFont(.caption2.weight(.semibold))
                                    .foregroundStyle(SemanticColors.tierColor("P1"))
                            }
                        }
                    } else if riskTrendChartMode == "p0p1_pct" {
                        HStack(spacing: 5) {
                            Circle().fill(p0Color).frame(width: 7, height: 7)
                            Text(english ? "P0+P1 Share of All Findings (%)" : "全指摘に占める P0+P1 の割合推移 (%)")
                                .uiFont(.caption2.weight(.semibold))
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        HStack(spacing: 5) {
                            Circle().fill(latestColor).frame(width: 7, height: 7)
                            Text(english ? "Org Average Risk Score (0–100)" : "全体平均リスクスコア推移 (0–100)")
                                .uiFont(.caption2.weight(.semibold))
                                .foregroundStyle(.secondary)
                        }
                    }

                    Spacer()

                    Picker("", selection: $riskTrendChartMode) {
                        Text(english ? "P0 / P1 Count" : "P0 / P1 件数").tag("p0p1_count")
                        Text(english ? "P0+P1 %" : "P0+P1 割合 (%)").tag("p0p1_pct")
                        Text(english ? "Risk Score" : "リスクスコア").tag("risk_score")
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: 300)
                }

                HStack(spacing: 4) {
                    Text(english ? "Range:" : "期間:")
                        .uiFont(.caption2)
                        .foregroundStyle(.secondary)
                    ForEach(RiskTrendRange.allCases) { r in
                        let isSelected = r == selectedRange
                        Button {
                            riskTrendRangeRaw = r.rawValue
                        } label: {
                            Text(r.label(english: english))
                                .uiFont(.system(size: 10, weight: isSelected ? .bold : .medium))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background(
                                    isSelected ? Color.accentColor.opacity(0.22) : Color.secondary.opacity(0.08),
                                    in: RoundedRectangle(cornerRadius: 5)
                                )
                                .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                    Spacer()
                }

                HStack(alignment: .center, spacing: 20) {
                    VStack(spacing: 4) {
                        HStack(alignment: .center, spacing: 6) {
                            VStack {
                                Text(formatAxis(maxAxisD))
                                Spacer()
                                Text(formatAxis(midAxisD))
                                Spacer()
                                Text(formatAxis(minAxisD))
                            }
                            .uiFont(.system(size: 9).monospacedDigit())
                            .foregroundStyle(.tertiary)
                            .frame(width: 28, height: 88, alignment: .trailing)

                            GeometryReader { geo in
                                let w = max(1, geo.size.width)
                                let h = max(1, geo.size.height)
                                let pad: CGFloat = 8
                                let usableW = max(1, w - pad * 2)
                                let usableH = max(1, h - pad * 2)

                                ZStack {
                                    // Subtle horizontal reference lines (min, mid, max)
                                    ForEach([0.0, 0.5, 1.0], id: \.self) { frac in
                                        let y = pad + usableH * CGFloat(1.0 - frac)
                                        Path { p in
                                            p.move(to: CGPoint(x: pad, y: y))
                                            p.addLine(to: CGPoint(x: w - pad, y: y))
                                        }
                                        .stroke(Color.secondary.opacity(0.18), style: StrokeStyle(lineWidth: 1, dash: [3, 3]))
                                    }

                                    if modePts.count < 2 {
                                        if monitorChecking {
                                            HStack(spacing: 6) {
                                                ProgressView().controlSize(.small)
                                                Text(
                                                    english
                                                        ? "Scanning repositories to update trend..."
                                                        : "新着コミットを解析して推移データを更新中…"
                                                )
                                                .uiFont(.caption2)
                                                .foregroundStyle(.secondary)
                                            }
                                            .padding(.horizontal, 12)
                                        } else {
                                            Text(
                                                english
                                                    ? "Only \(modePts.count) snapshot recorded so far — trend line appears after the next scan"
                                                    : "推移データは現在 \(modePts.count) 件です（次回の解析からグラフが表示されます）"
                                            )
                                            .uiFont(.caption2)
                                            .foregroundStyle(.secondary)
                                            .multilineTextAlignment(.center)
                                            .padding(.horizontal, 12)
                                        }
                                    } else if riskTrendChartMode == "p0p1_count" {
                                        // P1 Area + Line
                                        Path { path in
                                            for (idx, pt) in modePts.enumerated() {
                                                let x = xForPoint(pt, idx, pad, usableW)
                                                let val = Double(pt.orgP1Count ?? 0)
                                                let norm = min(1.0, max(0.0, (val - minAxisD) / axisSpanD))
                                                let y = pad + usableH * CGFloat(1.0 - norm)
                                                if idx == 0 {
                                                    path.move(to: CGPoint(x: x, y: h - pad))
                                                    path.addLine(to: CGPoint(x: x, y: y))
                                                } else {
                                                    path.addLine(to: CGPoint(x: x, y: y))
                                                }
                                            }
                                            if let firstPt = modePts.first, let lastPt = modePts.last {
                                                let xEnd = xForPoint(lastPt, modePts.count - 1, pad, usableW)
                                                path.addLine(to: CGPoint(x: xEnd, y: h - pad))
                                                let xStart = xForPoint(firstPt, 0, pad, usableW)
                                                path.addLine(to: CGPoint(x: xStart, y: h - pad))
                                            }
                                            path.closeSubpath()
                                        }
                                        .fill(LinearGradient(colors: [p1Color.opacity(0.18), p1Color.opacity(0.01)], startPoint: .top, endPoint: .bottom))

                                        Path { path in
                                            for (idx, pt) in modePts.enumerated() {
                                                let x = xForPoint(pt, idx, pad, usableW)
                                                let val = Double(pt.orgP1Count ?? 0)
                                                let norm = min(1.0, max(0.0, (val - minAxisD) / axisSpanD))
                                                let y = pad + usableH * CGFloat(1.0 - norm)
                                                if idx == 0 { path.move(to: CGPoint(x: x, y: y)) }
                                                else { path.addLine(to: CGPoint(x: x, y: y)) }
                                            }
                                        }
                                        .stroke(p1Color, style: StrokeStyle(lineWidth: 2.0, lineCap: .round, lineJoin: .round))

                                        // P0 Area + Line
                                        Path { path in
                                            for (idx, pt) in modePts.enumerated() {
                                                let x = xForPoint(pt, idx, pad, usableW)
                                                let val = Double(pt.orgP0Count ?? 0)
                                                let norm = min(1.0, max(0.0, (val - minAxisD) / axisSpanD))
                                                let y = pad + usableH * CGFloat(1.0 - norm)
                                                if idx == 0 {
                                                    path.move(to: CGPoint(x: x, y: h - pad))
                                                    path.addLine(to: CGPoint(x: x, y: y))
                                                } else {
                                                    path.addLine(to: CGPoint(x: x, y: y))
                                                }
                                            }
                                            if let firstPt = modePts.first, let lastPt = modePts.last {
                                                let xEnd = xForPoint(lastPt, modePts.count - 1, pad, usableW)
                                                path.addLine(to: CGPoint(x: xEnd, y: h - pad))
                                                let xStart = xForPoint(firstPt, 0, pad, usableW)
                                                path.addLine(to: CGPoint(x: xStart, y: h - pad))
                                            }
                                            path.closeSubpath()
                                        }
                                        .fill(LinearGradient(colors: [p0Color.opacity(0.24), p0Color.opacity(0.02)], startPoint: .top, endPoint: .bottom))

                                        Path { path in
                                            for (idx, pt) in modePts.enumerated() {
                                                let x = xForPoint(pt, idx, pad, usableW)
                                                let val = Double(pt.orgP0Count ?? 0)
                                                let norm = min(1.0, max(0.0, (val - minAxisD) / axisSpanD))
                                                let y = pad + usableH * CGFloat(1.0 - norm)
                                                if idx == 0 { path.move(to: CGPoint(x: x, y: y)) }
                                                else { path.addLine(to: CGPoint(x: x, y: y)) }
                                            }
                                        }
                                        .stroke(p0Color, style: StrokeStyle(lineWidth: 2.2, lineCap: .round, lineJoin: .round))

                                        ForEach(Array(modePts.enumerated()), id: \.offset) { idx, pt in
                                            let x = xForPoint(pt, idx, pad, usableW)
                                            let isLast = idx == modePts.count - 1
                                            let y1 = pad + usableH * CGFloat(1.0 - min(1.0, max(0.0, (Double(pt.orgP1Count ?? 0) - minAxisD) / axisSpanD)))
                                            let y0 = pad + usableH * CGFloat(1.0 - min(1.0, max(0.0, (Double(pt.orgP0Count ?? 0) - minAxisD) / axisSpanD)))
                                            Circle()
                                                .fill(isLast ? p1Color : p1Color.opacity(0.75))
                                                .frame(width: isLast ? 6.5 : 4, height: isLast ? 6.5 : 4)
                                                .position(x: x, y: y1)
                                            Circle()
                                                .fill(isLast ? p0Color : p0Color.opacity(0.8))
                                                .frame(width: isLast ? 7 : 4, height: isLast ? 7 : 4)
                                                .position(x: x, y: y0)
                                        }
                                    } else {
                                        let strokeColor = riskTrendChartMode == "p0p1_pct" ? p0Color : latestColor
                                        Path { path in
                                            for (idx, pt) in modePts.enumerated() {
                                                let x = xForPoint(pt, idx, pad, usableW)
                                                let val = riskTrendChartMode == "p0p1_pct"
                                                    ? (pt.orgP01Pct ?? 0.0)
                                                    : Double(pt.orgRiskScore ?? pt.riskScore)
                                                let norm = min(1.0, max(0.0, (val - minAxisD) / axisSpanD))
                                                let y = pad + usableH * CGFloat(1.0 - norm)
                                                if idx == 0 {
                                                    path.move(to: CGPoint(x: x, y: h - pad))
                                                    path.addLine(to: CGPoint(x: x, y: y))
                                                } else {
                                                    path.addLine(to: CGPoint(x: x, y: y))
                                                }
                                            }
                                            if let firstPt = modePts.first, let lastPt = modePts.last {
                                                let xEnd = xForPoint(lastPt, modePts.count - 1, pad, usableW)
                                                path.addLine(to: CGPoint(x: xEnd, y: h - pad))
                                                let xStart = xForPoint(firstPt, 0, pad, usableW)
                                                path.addLine(to: CGPoint(x: xStart, y: h - pad))
                                            }
                                            path.closeSubpath()
                                        }
                                        .fill(
                                            LinearGradient(
                                                colors: [strokeColor.opacity(0.28), strokeColor.opacity(0.02)],
                                                startPoint: .top,
                                                endPoint: .bottom
                                            )
                                        )

                                        Path { path in
                                            for (idx, pt) in modePts.enumerated() {
                                                let x = xForPoint(pt, idx, pad, usableW)
                                                let val = riskTrendChartMode == "p0p1_pct"
                                                    ? (pt.orgP01Pct ?? 0.0)
                                                    : Double(pt.orgRiskScore ?? pt.riskScore)
                                                let norm = min(1.0, max(0.0, (val - minAxisD) / axisSpanD))
                                                let y = pad + usableH * CGFloat(1.0 - norm)
                                                if idx == 0 { path.move(to: CGPoint(x: x, y: y)) }
                                                else { path.addLine(to: CGPoint(x: x, y: y)) }
                                            }
                                        }
                                        .stroke(strokeColor, style: StrokeStyle(lineWidth: 2.2, lineCap: .round, lineJoin: .round))

                                        ForEach(Array(modePts.enumerated()), id: \.offset) { idx, pt in
                                            let x = xForPoint(pt, idx, pad, usableW)
                                            let val = riskTrendChartMode == "p0p1_pct"
                                                ? (pt.orgP01Pct ?? 0.0)
                                                : Double(pt.orgRiskScore ?? pt.riskScore)
                                            let norm = min(1.0, max(0.0, (val - minAxisD) / axisSpanD))
                                            let y = pad + usableH * CGFloat(1.0 - norm)
                                            let isLast = idx == modePts.count - 1
                                            Circle()
                                                .fill(isLast ? strokeColor : strokeColor.opacity(0.75))
                                                .frame(width: isLast ? 7 : 4, height: isLast ? 7 : 4)
                                                .position(x: x, y: y)
                                        }
                                    }
                                }
                            }
                            .frame(height: 88)
                            .background(Color(nsColor: .windowBackgroundColor).opacity(0.45), in: RoundedRectangle(cornerRadius: 8))
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.4)))
                        }
                        if modePts.count >= 2 {
                            HStack {
                                Text(firstLabel)
                                Spacer()
                                if !midLabel.isEmpty {
                                    Text(midLabel)
                                    Spacer()
                                }
                                Text(lastLabel)
                            }
                            .uiFont(.system(size: 9.5).monospacedDigit())
                            .foregroundStyle(.tertiary)
                            .padding(.leading, 34)
                            .padding(.trailing, 4)
                        }
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Text("P0: \(p0Total)")
                                .uiFont(.subheadline.bold().monospacedDigit())
                                .foregroundStyle(SemanticColors.tierColor("P0"))
                            Text("·").foregroundStyle(.tertiary)
                            Text("P1: \(p1Total)")
                                .uiFont(.subheadline.bold().monospacedDigit())
                                .foregroundStyle(SemanticColors.tierColor("P1"))
                            Text(String(format: "(%.1f%%)", liveP01Pct))
                                .uiFont(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        HStack(spacing: 6) {
                            Text(english ? "Risk Score:" : "リスクスコア:")
                                .uiFont(.caption)
                                .foregroundStyle(.secondary)
                            Text("\(latestScore) / 100")
                                .uiFont(.caption.bold().monospacedDigit())
                                .foregroundStyle(latestColor)
                            if riskTrendChartMode == "risk_score", prevScorePt != nil, scoreDelta != 0 {
                                Text(scoreDelta > 0 ? "▲+\(scoreDelta)" : "▼\(scoreDelta)")
                                    .uiFont(.caption2.bold().monospacedDigit())
                                    .foregroundStyle(scoreDelta > 0 ? SemanticColors.role("dangerText") : SemanticColors.role("successText"))
                            }
                        }
                        Text(english ? "New: +\(totalNew) · Not detected: -\(totalResolved)" : "新規: +\(totalNew) · 再検出なし: -\(totalResolved)")
                            .uiFont(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                        HStack(spacing: 8) {
                            Text(english ? "Last \(reasonPts.count) scans" : "直近 \(reasonPts.count) スキャン")
                                .uiFont(.caption2)
                                .foregroundStyle(.tertiary)
                            if !reasonPts.isEmpty {
                                Button {
                                    withAnimation(.easeInOut(duration: 0.16)) {
                                        showRiskTrendReasons.toggle()
                                    }
                                } label: {
                                    HStack(spacing: 3) {
                                        Text(english ? (showRiskTrendReasons ? "Hide Reasons" : "Why it changed") : (showRiskTrendReasons ? "理由を閉じる" : "変動理由を見る"))
                                        Image(systemName: showRiskTrendReasons ? "chevron.up" : "chevron.down")
                                            .uiFont(.caption2)
                                    }
                                    .uiFont(.caption2.weight(.medium))
                                }
                                .buttonStyle(.link)
                            }
                        }
                    }
                    .frame(width: 230, alignment: .leading)
                }

                if showRiskTrendReasons && !reasonPts.isEmpty {
                    Divider()
                    VStack(alignment: .leading, spacing: 6) {
                        Text(english ? "Recent Scan Score Changes (Newest First)" : "直近スキャンのスコア変動理由（新しい順）")
                            .uiFont(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        ForEach(Array(reasonPts.reversed().prefix(10))) { pt in
                            HStack(spacing: 10) {
                                Text(pt.shortTimestamp)
                                    .uiFont(.caption2.monospacedDigit())
                                    .foregroundStyle(.tertiary)
                                    .frame(width: 76, alignment: .leading)
                                Text(pt.repo.isEmpty ? (english ? "Organization" : "全体") : pt.repo)
                                    .uiFont(.caption.weight(.medium))
                                    .lineLimit(1)
                                    .frame(maxWidth: 210, alignment: .leading)
                                Text("Risk \(pt.repoRiskScore)")
                                    .uiFont(.caption.monospacedDigit().weight(.semibold))
                                    .foregroundStyle(riskScoreColor(pt.repoRiskScore))
                                if pt.repoDelta != 0 {
                                    Text(pt.repoDelta > 0 ? "▲+\(pt.repoDelta)" : "▼\(pt.repoDelta)")
                                        .uiFont(.caption2.bold().monospacedDigit())
                                        .foregroundStyle(pt.repoDelta > 0 ? SemanticColors.role("dangerText") : SemanticColors.role("successText"))
                                } else {
                                    Text(english ? "±0" : "±0")
                                        .uiFont(.caption2.monospacedDigit())
                                        .foregroundStyle(.tertiary)
                                }
                                Spacer()
                                HStack(spacing: 6) {
                                    if pt.newCount > 0 {
                                        Text(english ? "+\(pt.newCount) new" : "新規+\(pt.newCount)")
                                            .uiFont(.caption2.monospacedDigit())
                                            .foregroundStyle(SemanticColors.role("dangerText"))
                                    }
                                    if pt.resolvedCount > 0 {
                                        Text(english ? "-\(pt.resolvedCount) not detected" : "再検出なし-\(pt.resolvedCount)")
                                            .uiFont(.caption2.monospacedDigit())
                                            .foregroundStyle(SemanticColors.role("successText"))
                                    }
                                    Text("P0:\(pt.p0Count) P1:\(pt.p1Count)")
                                        .uiFont(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                    if pt.orgRiskScore == nil {
                                        Text(english ? "(single repo)" : "(単体)")
                                            .uiFont(.caption2)
                                            .foregroundStyle(.tertiary)
                                    }
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }
                    .padding(.top, 2)
                }
            }
            .padding(10)
        }
    }

    @ViewBuilder
    private func tierDeltaDetailSheet(_ ctx: TierDeltaContext) -> some View {
        let resolvedReqs: [RemediationRequestRecord] = remediationRequests.values
            .filter { rec in
                guard rec.status == "resolved" else { return false }
                if rec.tier.uppercased() != ctx.tier { return false }
                if let r = ctx.repo, !r.isEmpty, rec.repo != r { return false }
                return true
            }
            .sorted { ($0.resolvedAt ?? "") > ($1.resolvedAt ?? "") }

        let monitorResolved: [(repo: String, title: String, file: String, detectedAt: String, commit: String)] = monitorUpdates.flatMap { ev -> [(String, String, String, String, String)] in
            if let r = ctx.repo, !r.isEmpty, ev.repo != r { return [] }
            return ev.resolvedFindings
                .filter { f in
                    let sev = f.severity.lowercased()
                    switch ctx.tier {
                    case "P0": return f.requiresRevoke || sev == "critical"
                    case "P1": return !f.requiresRevoke && sev == "high"
                    case "P2": return sev == "medium" || sev == "warning"
                    default: return sev == "low" || sev == "info"
                    }
                }
                .map { (ev.repo, $0.title, $0.file, ev.detectedAt, ev.newCommit) }
        }

        let scopedHist: [AspmHistoryPoint] = {
            if let r = ctx.repo, !r.isEmpty {
                return Array(aspmHistory.filter { $0.repo == r }.suffix(20))
            }
            return Array(aspmHistory.filter { $0.orgP0Count != nil && $0.orgP1Count != nil }.suffix(20))
        }()

        let countForPoint: (AspmHistoryPoint) -> Int = { pt in
            if ctx.repo != nil {
                switch ctx.tier {
                case "P0": return pt.p0Count
                case "P1": return pt.p1Count
                case "P2": return pt.p2Count
                default: return pt.p3Count
                }
            } else {
                switch ctx.tier {
                case "P0": return pt.orgP0Count ?? pt.p0Count
                case "P1": return pt.orgP1Count ?? pt.p1Count
                case "P2": return pt.orgP2Count ?? pt.p2Count
                default: return pt.orgP3Count ?? pt.p3Count
                }
            }
        }

        let transitions: [(timestamp: String, repo: String, before: Int, after: Int, diff: Int)] = {
            var list: [(String, String, Int, Int, Int)] = []
            for i in 1..<scopedHist.count {
                let prev = countForPoint(scopedHist[i - 1])
                let curr = countForPoint(scopedHist[i])
                if curr != prev {
                    list.append((scopedHist[i].timestamp, scopedHist[i].repo, prev, curr, curr - prev))
                }
            }
            return list.reversed()
        }()

        let deltaStr = ctx.delta < 0 ? "▼\(ctx.delta)" : "▲+\(ctx.delta)"
        let deltaColor: Color = ctx.delta < 0 ? SemanticColors.role("successText") : SemanticColors.role("dangerText")

        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Text(ctx.tier)
                    .uiFont(.caption.monospaced().bold())
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(SemanticColors.tierAccent(ctx.tier).opacity(0.18), in: Capsule())
                    .foregroundStyle(SemanticColors.tierColor(ctx.tier))
                Text(deltaStr)
                    .uiFont(.subheadline.monospacedDigit().bold())
                    .foregroundStyle(deltaColor)
                Text(
                    english
                        ? "Change Breakdown" + (ctx.repo.map { " · \($0)" } ?? " · All Repositories")
                        : "変動の内訳" + (ctx.repo.map { " · \($0)" } ?? " · 全リポジトリ")
                )
                .uiFont(.headline)
                .lineLimit(1)
                Spacer()
                Button(english ? "Close" : "閉じる") {
                    tierDeltaSheetContext = nil
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if ctx.delta > 0 {
                        // 1a. Newly Added Findings (when delta > 0)
                        GroupBox {
                            VStack(alignment: .leading, spacing: 8) {
                                Label(
                                    english
                                        ? "Newly Detected Findings (\(tierDeltaNewItems.count))"
                                        : "新しく増えた項目（\(tierDeltaNewItems.count)件）",
                                    systemImage: "plus.circle.fill"
                                )
                                .uiFont(.subheadline.weight(.semibold))
                                .foregroundStyle(SemanticColors.role("dangerText"))

                                if tierDeltaLoadingNew {
                                    HStack(spacing: 8) {
                                        ProgressView().controlSize(.small)
                                        Text(english ? "Loading new findings…" : "新着項目を読み込み中…")
                                            .uiFont(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                } else if tierDeltaNewItems.isEmpty {
                                    Text(
                                        english
                                            ? "No findings are currently flagged as NEW in this tier. The increase may be from an earlier scan or newly added repository (see timeline below)."
                                            : "直近スキャンで NEW 印が付いた項目は見つかりませんでした。過去の増分や新規リポジトリ追加による増加の可能性があります（下の推移履歴を参照）。"
                                    )
                                    .uiFont(.caption)
                                    .foregroundStyle(.secondary)
                                } else {
                                    ForEach(tierDeltaNewItems.prefix(20)) { item in
                                        VStack(alignment: .leading, spacing: 2) {
                                            HStack(spacing: 6) {
                                                if item.isNew {
                                                    Text("NEW")
                                                        .uiFont(.system(size: 9, weight: .bold))
                                                        .padding(.horizontal, 5)
                                                        .padding(.vertical, 1)
                                                        .background(SemanticColors.role("dangerText").opacity(0.16), in: Capsule())
                                                        .foregroundStyle(SemanticColors.role("dangerText"))
                                                }
                                                Text(item.repoName)
                                                    .uiFont(.caption.weight(.semibold))
                                                Spacer()
                                                if !item.detectedAt.isEmpty, let d = formattedAnalysisDate(item.detectedAt) {
                                                    Text(d)
                                                        .uiFont(.caption2.monospacedDigit())
                                                        .foregroundStyle(.secondary)
                                                }
                                            }
                                            Text(item.title)
                                                .uiFont(.caption)
                                            if !item.file.isEmpty {
                                                Text(item.file)
                                                    .uiFont(.caption2.monospaced())
                                                    .foregroundStyle(.secondary)
                                            }
                                        }
                                        .padding(.vertical, 4)
                                        Divider()
                                    }
                                }
                            }
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } else {
                        // 1b. Confirmed Findings to review (when delta < 0)
                        GroupBox {
                        VStack(alignment: .leading, spacing: 8) {
                            Label(
                                english
                                    ? "Findings to review (\(resolvedReqs.count + monitorResolved.count))"
                                    : "再検出なし・確認対象（\(resolvedReqs.count + monitorResolved.count)件）",
                                systemImage: "checkmark.seal.fill"
                            )
                            .uiFont(.subheadline.weight(.semibold))
                            .foregroundStyle(SemanticColors.role("successText"))

                            if resolvedReqs.isEmpty && monitorResolved.isEmpty {
                                Text(
                                    english
                                        ? "No tracked remediation requests were marked resolved in this window. The change may have come from a repository rescan, rule refinement, or untracked fix (see scan timeline below)."
                                        : "修正依頼トラッカーで解消確認された記録はありません。未依頼での修正、再スキャン、または誤検知除外ルール改善による減少の可能性があります（下の推移履歴を参照）。"
                                )
                                .uiFont(.caption)
                                .foregroundStyle(.secondary)
                            } else {
                                ForEach(resolvedReqs) { rec in
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(rec.repo)
                                                .uiFont(.caption.weight(.semibold))
                                            if let sha = rec.resolvedCommit, !sha.isEmpty {
                                                Text(String(sha.prefix(7)))
                                                    .uiFont(.caption2.monospaced())
                                                    .foregroundStyle(.secondary)
                                            }
                                            Spacer()
                                            if let resAt = rec.resolvedAt, let d = formattedAnalysisDate(resAt) {
                                                Text(d)
                                                    .uiFont(.caption2.monospacedDigit())
                                                    .foregroundStyle(.secondary)
                                            }
                                        }
                                        Text(rec.title)
                                            .uiFont(.caption)
                                        if !rec.file.isEmpty {
                                            Text(rec.file)
                                                .uiFont(.caption2.monospaced())
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                    .padding(.vertical, 4)
                                    Divider()
                                }
                                ForEach(Array(monitorResolved.enumerated()), id: \.offset) { _, item in
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(item.repo)
                                                .uiFont(.caption.weight(.semibold))
                                            if !item.commit.isEmpty {
                                                Text(String(item.commit.prefix(7)))
                                                    .uiFont(.caption2.monospaced())
                                                    .foregroundStyle(.secondary)
                                            }
                                            Spacer()
                                            if let d = formattedAnalysisDate(item.detectedAt) {
                                                Text(d)
                                                    .uiFont(.caption2.monospacedDigit())
                                                    .foregroundStyle(.secondary)
                                            }
                                        }
                                        Text(item.title)
                                            .uiFont(.caption)
                                        if !item.file.isEmpty {
                                            Text(item.file)
                                                .uiFont(.caption2.monospaced())
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                    .padding(.vertical, 4)
                                    Divider()
                                }
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    }

                    // 2. Scan History Transitions
                    GroupBox {
                        VStack(alignment: .leading, spacing: 8) {
                            Label(
                                english ? "When the Count Changed (Scan Timeline)" : "いつ・どのリポジトリの再スキャンで変動したか",
                                systemImage: "clock.arrow.circlepath"
                            )
                            .uiFont(.subheadline.weight(.semibold))

                            if transitions.isEmpty {
                                Text(english ? "No intermediate step changes recorded." : "スキャン履歴上の増減ポイントは記録されていません。")
                                    .uiFont(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                ForEach(Array(transitions.enumerated()), id: \.offset) { _, tr in
                                    let c: Color = tr.diff < 0 ? SemanticColors.role("successText") : SemanticColors.role("dangerText")
                                    let dTxt = tr.diff < 0 ? "\(tr.diff)" : "+\(tr.diff)"
                                    HStack(spacing: 8) {
                                        Text("\(tr.before) → \(tr.after)")
                                            .uiFont(.caption.monospacedDigit().weight(.semibold))
                                        Text("(\(dTxt))")
                                            .uiFont(.caption.monospacedDigit().bold())
                                            .foregroundStyle(c)
                                        Text(tr.repo.isEmpty ? (english ? "Portfolio" : "全体") : tr.repo)
                                            .uiFont(.caption)
                                            .lineLimit(1)
                                        Spacer()
                                        Text(formattedAnalysisDate(tr.timestamp) ?? tr.timestamp)
                                            .uiFont(.caption2.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding(16)
            }
        }
        .frame(minWidth: 580, minHeight: 420)
        .task(id: ctx.id) {
            guard ctx.delta > 0 else {
                tierDeltaNewItems = []
                return
            }
            tierDeltaLoadingNew = true
            tierDeltaNewItems = []
            defer { tierDeltaLoadingNew = false }
            guard let state = try? await requestJSON("/api/state"),
                  let diagrams = state["diagrams"] as? [[String: Any]] else { return }
            let increasedRepos = Set(transitions.filter { $0.diff > 0 }.map(\.repo))
            var newOnly: [DrilldownFindingItem] = []
            var fallbackFromIncreasedRepos: [DrilldownFindingItem] = []
            for d in diagrams {
                if (d["is_root"] as? Bool) == true { continue }
                let repoName = (d["repo"] as? String) ?? (d["github_url"] as? String) ?? ""
                if let targetRepo = ctx.repo, !targetRepo.isEmpty, repoName != targetRepo { continue }
                let did = (d["id"] as? String) ?? ""
                let repoTs = (d["analyzed_at"] as? String) ?? (d["updatedAt"] as? String) ?? ""
                let cr = d["coderabbit"] as? [String: Any]
                let actions = cr?["action_items"] as? [[String: Any]] ?? []
                var seen = Set<String>()
                for it in actions {
                    if (it["suppressed"] as? Bool) == true { continue }
                    let t = ((it["priority_tier"] as? String) ?? "P2").uppercased()
                    if t != ctx.tier { continue }
                    let titleStr = (it["title"] as? String) ?? ""
                    let fileStr = ((it["file"] as? String) ?? "").components(separatedBy: " (Target:").first ?? ""
                    let key = "\(did)|\(titleStr)|\(fileStr)"
                    if seen.contains(key) { continue }
                    seen.insert(key)
                    let isNewFlag = (it["is_new"] as? Bool) ?? false
                    let detAt = (it["detected_at"] as? String) ?? (it["first_seen"] as? String) ?? repoTs
                    let item = DrilldownFindingItem(
                        id: key,
                        diagramId: did,
                        repoName: repoName,
                        tier: t,
                        title: titleStr,
                        file: fileStr,
                        reason: (it["priority_reason"] as? String) ?? "",
                        fingerprint: (it["fingerprint"] as? String) ?? "",
                        detectedAt: detAt,
                        isNew: isNewFlag,
                        owaspId: (it["owasp_id"] as? String) ?? "",
                        owaspLabel: (english ? (it["owasp_label_en"] as? String) : (it["owasp_label_ja"] as? String)) ?? (it["owasp_label_ja"] as? String) ?? "",
                        owaspVersion: (it["owasp_version"] as? String) ?? owaspActiveVersion,
                        verifiabilityStatus: (it["verifiability_status"] as? String) ?? "verifiable",
                        verifiabilityReason: (english ? (it["verifiability_reason_en"] as? String) : (it["verifiability_reason_ja"] as? String)) ?? (it["verifiability_reason_ja"] as? String) ?? "",
                        verifiabilityUnblock: (english ? (it["verifiability_unblock_en"] as? String) : (it["verifiability_unblock_ja"] as? String)) ?? (it["verifiability_unblock_ja"] as? String) ?? "",
                        verificationState: (it["verification_state"] as? String) ?? "",
                        recoveryKind: (it["recovery_kind"] as? String) ?? "",
                        recoveryTool: (it["recovery_tool"] as? String) ?? "",
                        recoveryRoute: (it["recovery_route"] as? String) ?? "",
                        repoUrl: (d["url"] as? String) ?? ""
                    )
                    if isNewFlag {
                        newOnly.append(item)
                    } else if increasedRepos.contains(repoName) {
                        fallbackFromIncreasedRepos.append(item)
                    }
                }
            }
            let chosen = !newOnly.isEmpty ? newOnly : fallbackFromIncreasedRepos
            tierDeltaNewItems = chosen.sorted { $0.detectedAt > $1.detectedAt }
        }
    }

    private func buildOrgDatedPoints(
        _ historyPts: [AspmHistoryPoint],
        keyPath: KeyPath<AspmHistoryPoint, Int?>,
        live: Int,
        tag: String
    ) -> [DatedMetricPoint] {
        var pts = historyPts.compactMap { h -> DatedMetricPoint? in
            guard let d = h.parsedDate, let v = h[keyPath: keyPath] else { return nil }
            return DatedMetricPoint(id: "\(tag)-\(h.id)", date: d, value: v)
        }
        let now = Date()
        if let last = pts.last {
            if now.timeIntervalSince(last.date) > 60 || last.value != live {
                pts.append(DatedMetricPoint(id: "\(tag)-live", date: now, value: live))
            }
        } else {
            pts.append(DatedMetricPoint(id: "\(tag)-live", date: now, value: live))
        }
        return pts
    }

    private func buildRepoDatedPoints(
        _ historyPts: [AspmHistoryPoint],
        keyPath: KeyPath<AspmHistoryPoint, Int>,
        live: Int,
        tag: String
    ) -> [DatedMetricPoint] {
        var pts = historyPts.compactMap { h -> DatedMetricPoint? in
            guard let d = h.parsedDate else { return nil }
            return DatedMetricPoint(id: "\(tag)-\(h.id)", date: d, value: h[keyPath: keyPath])
        }
        let now = Date()
        if let last = pts.last {
            if now.timeIntervalSince(last.date) > 60 || last.value != live {
                pts.append(DatedMetricPoint(id: "\(tag)-live", date: now, value: live))
            }
        } else {
            pts.append(DatedMetricPoint(id: "\(tag)-live", date: now, value: live))
        }
        return pts
    }

    private func priorityHeroCard(
        tier: String,
        title: String,
        count: Int,
        sharePct: Double,
        subtitle: String,
        statusBadge: String?,
        statusIsPositive: Bool = false,
        symbol: String,
        accent: Color,
        textTint: Color,
        trendSeries: [Int] = [],
        datedTrend: [DatedMetricPoint] = [],
        isSelected: Bool = false,
        showReverify: Bool = true,
        onReverify: (() -> Void)? = nil,
        isReverifyingOverride: Bool = false,
        repoScope: String? = nil,
        action: @escaping () -> Void
    ) -> some View {
        let effectiveAccent = count > 0 ? accent : Color.secondary
        let effectiveText = count > 0 ? textTint : Color.secondary
        let highlight = (tier == "P0" || tier == "P1") && count > 0
        let badgeTint = statusIsPositive ? SemanticColors.role("successText") : effectiveText
        let trendDelta: Int? = trendSeries.count >= 2 ? ((trendSeries.last ?? 0) - (trendSeries.first ?? 0)) : nil
        let isReverifyingThis = isReverifyingOverride || (onReverify == nil && reverifyingTier == tier)
        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Image(systemName: symbol)
                    .uiFont(.caption)
                    .foregroundStyle(effectiveAccent)
                Text("\(tier) \(title)")
                    .uiFont(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Spacer(minLength: 4)
                if showReverify && count > 0 {
                    Button {
                        if let custom = onReverify {
                            custom()
                        } else {
                            Task { await reloadAndAnalyzeRepositories(force: true, tier: tier) }
                        }
                    } label: {
                        if isReverifyingThis {
                            ProgressView().controlSize(.mini)
                        } else {
                            HStack(spacing: 3) {
                                Image(systemName: "arrow.clockwise")
                                    .uiFont(.system(size: 9, weight: .semibold))
                                Text(english ? "Re-verify" : "再検査")
                                    .uiFont(.system(size: 9.5, weight: .medium))
                            }
                            .foregroundStyle(.secondary)
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .disabled(refreshingList || !backend.isReady)
                    .help(english ? "Force re-scan repositories with \(tier) findings" : "\(tier) 指摘のあるリポジトリを強制再検査")
                }
                Image(systemName: "chevron.right")
                    .uiFont(.system(size: 9))
                    .foregroundStyle(.tertiary)
            }
            Button(action: action) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text("\(count)")
                            .uiFont(.title3.bold().monospacedDigit())
                            .foregroundStyle(highlight ? effectiveAccent : (count > 0 ? .primary : .secondary))
                            .lineLimit(1)
                            .minimumScaleFactor(0.75)
                        Text(String(format: "%.0f%%", sharePct))
                            .uiFont(.caption2.monospacedDigit())
                            .foregroundStyle(.tertiary)
                        Spacer(minLength: 0)
                        if let badge = statusBadge {
                            Text(badge)
                                .uiFont(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1.5)
                                .background(badgeTint.opacity(0.16), in: Capsule())
                                .foregroundStyle(badgeTint)
                        }
                    }

                    // Date-axis mini sparkline + delta badge (unified with Dashboard)
                    HStack(alignment: .center, spacing: 6) {
                        DateSparklineView(points: datedTrend, color: effectiveAccent, height: 28)

                        if let delta = trendDelta {
                            let deltaColor: Color = delta < 0
                                ? SemanticColors.role("successText")
                                : (delta > 0 ? SemanticColors.role("dangerText") : Color.secondary)
                            let deltaText = delta < 0 ? "▼\(delta)" : (delta > 0 ? "▲+\(delta)" : "±0")
                            Text(deltaText)
                                .uiFont(.system(size: 9.5, weight: .semibold).monospacedDigit())
                                .foregroundStyle(deltaColor)
                                .padding(.horizontal, delta != 0 ? 5 : 0)
                                .padding(.vertical, delta != 0 ? 1.5 : 0)
                                .background(delta != 0 ? deltaColor.opacity(0.14) : Color.clear, in: Capsule())
                                .contentShape(Capsule())
                                .onTapGesture {
                                    if delta != 0 {
                                        tierDeltaSheetContext = TierDeltaContext(tier: tier, repo: repoScope, delta: delta)
                                    } else {
                                        action()
                                    }
                                }
                                .help(
                                    delta != 0
                                        ? (english ? "Click to see what changed (\(deltaText))" : "クリックして \(deltaText) の内訳（修正済・推移）を確認")
                                        : ""
                                )
                        }
                    }
                    .padding(.vertical, 2)

                    Text(subtitle)
                        .uiFont(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            highlight ? effectiveAccent.opacity(0.11) : Color(nsColor: .controlBackgroundColor),
            in: RoundedRectangle(cornerRadius: 10)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(
                    isSelected
                        ? effectiveAccent
                        : (highlight ? effectiveAccent.opacity(0.42) : Color.secondary.opacity(0.22)),
                    lineWidth: isSelected ? 1.5 : 1
                )
        )
    }

    private func summaryMetricCard(
        title: String,
        value: String,
        subtitle: String,
        symbol: String,
        tint: Color,
        highlightTint: Color? = nil,
        action: (() -> Void)? = nil
    ) -> some View {
        let content = VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(title)
                    .uiFont(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Spacer()
                Image(systemName: symbol)
                    .uiFont(.caption)
                    .foregroundStyle(tint)
            }
            Text(value)
                .uiFont(.headline.bold().monospacedDigit())
                .foregroundStyle(highlightTint ?? .primary)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
            HStack(spacing: 4) {
                Text(subtitle)
                    .uiFont(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                if action != nil {
                    Spacer()
                    Image(systemName: "chevron.right")
                        .uiFont(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 7)
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .background(
            highlightTint.map { $0.opacity(0.12) } ?? Color(nsColor: .controlBackgroundColor),
            in: RoundedRectangle(cornerRadius: 8)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(highlightTint?.opacity(0.42) ?? Color.secondary.opacity(0.22), lineWidth: 1)
        )
        return Group {
            if let action {
                Button(action: action) {
                    content
                }
                .buttonStyle(.plain)
            } else {
                content
            }
        }
    }

    private var auditListView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 10) {
                        Text(english ? "Saved analyses" : "保存済みの解析").uiFont(.headline)
                        Text("\(dashboardRepositories.count)").foregroundStyle(.secondary)
                        Spacer()
                        if !listRefreshNote.isEmpty {
                            Text(listRefreshNote)
                                .uiFont(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Picker(english ? "Sort" : "並び替え", selection: $dashboardSortOrderRaw) {
                            ForEach(DashboardSortOrder.allCases) { option in
                                Text(option.title(english: english)).tag(option.rawValue)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 195)
                        .help(english ? "Sort saved analyses" : "保存済みの解析を並び替え")
                        Button {
                            Task { await reloadAndAnalyzeRepositories() }
                        } label: {
                            HStack(spacing: 6) {
                                if refreshingList {
                                    ProgressView()
                                        .controlSize(.small)
                                } else {
                                    Image(systemName: "arrow.clockwise")
                                }
                                Text(refreshingList
                                     ? (english ? "Analyzing…" : "解析中…")
                                     : (english ? "Reload list" : "一覧を更新"))
                            }
                        }
                        .disabled(refreshingList || !coordinator.ready)
                    }
                    HStack(spacing: 12) {
                        HStack(spacing: 4) {
                            Text("P0")
                                .uiFont(.caption2.bold())
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color(red: 0.92, green: 0.24, blue: 0.28).opacity(0.22), in: Capsule())
                                .foregroundStyle(Color(red: 0.92, green: 0.24, blue: 0.28))
                            Text(english ? "Critical (Secrets/Malware)" : "緊急（シークレット漏洩等）")
                                .uiFont(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        HStack(spacing: 4) {
                            Text("P1")
                                .uiFont(.caption2.bold())
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.orange.opacity(0.18), in: Capsule())
                                .foregroundStyle(.orange)
                            Text(english ? "High (Immediate Fix)" : "高（重大脆弱性・即時対応）")
                                .uiFont(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        HStack(spacing: 4) {
                            Text("P2")
                                .uiFont(.caption2.bold())
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.yellow.opacity(0.18), in: Capsule())
                                .foregroundStyle(.yellow)
                            Text(english ? "Medium (Planned Fix)" : "中（一般的な脆弱性）")
                                .uiFont(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        HStack(spacing: 4) {
                            Text("P3")
                                .uiFont(.caption2.bold())
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(SemanticColors.role("infoText").opacity(0.18), in: Capsule())
                                .foregroundStyle(SemanticColors.role("infoText"))
                            Text(english ? "Low (Info)" : "低（軽微・情報）")
                                .uiFont(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    if dashboardRepositories.isEmpty {
                        ContentUnavailableView(
                            query.isEmpty ? (english ? "No timestamped analyses yet" : "解析日時付きの保存データはありません") :
                                (english ? "No matching repositories" : "一致するリポジトリはありません"),
                            systemImage: query.isEmpty ? "folder.badge.plus" : "magnifyingglass",
                            description: Text(query.isEmpty ?
                                (english ? "Click \"Reload list\" or re-scan a repository to record an analysis timestamp." : "「一覧を更新」またはリポジトリの再スキャンを実行すると解析日時が記録されてここに表示されます。") :
                                (english ? "Try another search." : "検索語を変更してください。")))
                    } else {
                        let visibleRepos = pagedDashboardRepositories
                        VStack(spacing: 0) {
                            ForEach(visibleRepos) { repo in
                                repositoryRow(repo)
                                if repo.id != visibleRepos.last?.id { Divider().padding(.leading, 48) }
                            }
                        }
                        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(.separator.opacity(0.5)))

                        HStack(spacing: 12) {
                            HStack(spacing: 6) {
                                Text(english ? "Per page" : "表示件数")
                                    .uiFont(.caption)
                                    .foregroundStyle(.secondary)
                                Picker(english ? "Per page" : "表示件数", selection: $dashboardPageSize) {
                                    ForEach([10, 20, 30, 40, 50], id: \.self) { size in
                                        Text(english ? "\(size)" : "\(size)件").tag(size)
                                    }
                                }
                                .labelsHidden()
                                .frame(width: 78)
                            }
                            Spacer()
                            let currentPage = min(dashboardPageIndex, max(0, dashboardPageCount - 1)) + 1
                            Text(english
                                 ? "Page \(currentPage) of \(dashboardPageCount) (\(dashboardRepositories.count) items)"
                                 : "\(currentPage) / \(dashboardPageCount) ページ（全 \(dashboardRepositories.count) 件）")
                                .uiFont(.caption)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 6) {
                                Button {
                                    dashboardPageIndex = max(0, min(dashboardPageIndex, dashboardPageCount - 1) - 1)
                                } label: {
                                    Label(english ? "Previous" : "前へ", systemImage: "chevron.left")
                                }
                                .disabled(currentPage <= 1)
                                Button {
                                    dashboardPageIndex = min(dashboardPageCount - 1, currentPage)
                                } label: {
                                    Label(english ? "Next" : "次へ", systemImage: "chevron.right")
                                }
                                .disabled(currentPage >= dashboardPageCount)
                            }
                        }
                        .padding(.top, 4)
                    }
                    Text(english ? "Counts reflect saved findings. Open a repository to inspect evidence and scan details." :
                            "件数は保存済みの指摘です。根拠や解析の詳細は各リポジトリで確認できます。")
                        .uiFont(.caption).foregroundStyle(.secondary)
                }
            }
            .padding(.top, 14)
            .padding(.horizontal, 28)
            .padding(.bottom, 28)
            .frame(maxWidth: 1100, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
    }

    @ViewBuilder
    private func nativeRepositoryAuditView(_ repo: WorkspaceRepository) -> some View {
        let aspm = aspmRepos.first(where: { $0.id == repo.id || $0.repo == repo.name })
        let p0Count = repoAuditItems.filter { $0.tier == "P0" }.count
        let p1Count = repoAuditItems.filter { $0.tier == "P1" }.count
        let p2Count = repoAuditItems.filter { $0.tier == "P2" }.count
        let p3Count = repoAuditItems.filter { $0.tier == "P3" }.count

        let tierScoped: [DrilldownFindingItem] = repoAuditTierFilter == "ALL"
            ? repoAuditItems
            : repoAuditItems.filter { $0.tier == repoAuditTierFilter }

        let statusScoped: [DrilldownFindingItem] = {
            switch repoAuditRequestFilter {
            case "unrequested":
                return tierScoped.filter { remediationRequests[$0.fingerprint]?.status != "requested" }
            case "requested":
                return tierScoped.filter { remediationRequests[$0.fingerprint]?.status == "requested" }
            default:
                return tierScoped
            }
        }()

        let searchQ = repoAuditSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filteredItems: [DrilldownFindingItem] = searchQ.isEmpty ? statusScoped : statusScoped.filter {
            $0.title.lowercased().contains(searchQ)
                || $0.file.lowercased().contains(searchQ)
                || $0.reason.lowercased().contains(searchQ)
                || $0.description.lowercased().contains(searchQ)
        }
        let groups = groupedDrilldownItems(filteredItems)
        let unrequestedItems = tierScoped.filter { remediationRequests[$0.fingerprint]?.status != "requested" }
        let unrequestedGroups = groupedDrilldownItems(unrequestedItems)

        let resolvedRecords: [RemediationRequestRecord] = remediationRequests.values
            .filter { rec in
                rec.status == "resolved"
                    && rec.repo == repo.name
                    && (repoAuditTierFilter == "ALL" || rec.tier.uppercased() == repoAuditTierFilter)
            }
            .sorted { ($0.resolvedAt ?? "") > ($1.resolvedAt ?? "") }
        let isResolvedTab = repoAuditRequestFilter == "resolved"

        VStack(alignment: .leading, spacing: 14) {
            if let head = lastKnownHead(repo), MonitorEvidence.isStale(saved: repo.commit, head: head) {
                let saved = repo.commit.isEmpty ? "—" : String(repo.commit.prefix(7))
                Label(english
                      ? "Latest commit not audited · Last seen \(head.prefix(7)) · Showing \(saved)"
                      : "最新コミット未監査 ・ 最終確認 \(head.prefix(7)) ・ 表示中の監査結果 \(saved)",
                      systemImage: "exclamationmark.triangle.fill")
                    .uiFont(.callout.bold())
                    .foregroundStyle(SemanticColors.tierColor("P1"))
                    .fixedSize(horizontal: false, vertical: true)
            }
            // Header row (matching Dashboard native typography)
            HStack(alignment: .center, spacing: 12) {
                if let aspm {
                    let gateTint: Color = {
                        switch aspm.releaseGate {
                        case "BLOCK": return SemanticColors.tierColor("P0")
                        case "WARN": return SemanticColors.tierColor("P1")
                        case "PASS": return SemanticColors.role("successText")
                        default: return .secondary
                        }
                    }()
                    Text(aspm.releaseGate)
                        .uiFont(.caption.monospaced().bold())
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(gateTint.opacity(0.18), in: Capsule())
                        .foregroundStyle(gateTint)
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text(repo.name)
                        .uiFont(.title2.bold())
                        .lineLimit(1)
                    HStack(spacing: 8) {
                        if !repo.commit.isEmpty {
                            Text(String(repo.commit.prefix(10)))
                        }
                        if let analyzedLabel = formattedAnalysisDate(repo.analyzedAt) {
                            Text("·")
                            Text(english ? "Analyzed: \(analyzedLabel)" : "解析日時: \(analyzedLabel)")
                        }
                    }
                    .uiFont(.caption.monospaced())
                    .foregroundStyle(.secondary)
                }
                Spacer(minLength: 10)
                HStack(spacing: 8) {
                    Button {
                        clientReportStudioInitialRepo = repo.name
                        showClientReportStudio = true
                    } label: {
                        Label(english ? "Client Report" : "顧客提出レポート", systemImage: "doc.richtext")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!backend.isReady)

                    Button {
                        Task { await rescanSingleRepository(repo) }
                    } label: {
                        if repoAuditRescanning {
                            HStack(spacing: 5) {
                                ProgressView().controlSize(.small)
                                Text(english ? "Scanning…" : "再スキャン中…")
                            }
                        } else {
                            Label(english ? "Re-scan" : "再スキャン", systemImage: "arrow.clockwise")
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(repoAuditRescanning || !backend.isReady)

                    if let ghURL = URL(string: "https://github.com/\(repo.name)"), repo.name.contains("/") {
                        Button {
                            NSWorkspace.shared.open(ghURL)
                        } label: {
                            Label("GitHub ↗", systemImage: "arrow.up.right.square")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }

            // 4 clickable P0-P3 KPI cards (identical design + mini sparkline as Dashboard)
            let repoTotal = max(1, p0Count + p1Count + p2Count + p3Count)
            let requestedCountFor: (String) -> Int = { tier in
                repoAuditItems.filter { $0.tier == tier && remediationRequests[$0.fingerprint]?.status == "requested" }.count
            }
            let tierStatusBadge: (String, Int) -> (String?, Bool) = { tier, total in
                guard total > 0 else { return (nil, false) }
                let req = requestedCountFor(tier)
                if req >= total {
                    return (english ? "✓ All requested" : "✓ 全件依頼済", true)
                }
                if req > 0 {
                    return (english ? "\(req) requested" : "依頼済 \(req)件", false)
                }
                return (english ? "\(total) unrequested" : "未依頼 \(total)件", false)
            }
            let p0Badge = tierStatusBadge("P0", p0Count)
            let p1Badge = tierStatusBadge("P1", p1Count)
            let p2Badge = tierStatusBadge("P2", p2Count)
            let p3Badge = tierStatusBadge("P3", p3Count)
            let repoHist = Array(aspmHistory.filter { $0.repo == repo.name }.suffix(12))
            let p0Dated = buildRepoDatedPoints(repoHist, keyPath: \.p0Count, live: p0Count, tag: "repo-p0")
            let p1Dated = buildRepoDatedPoints(repoHist, keyPath: \.p1Count, live: p1Count, tag: "repo-p1")
            let p2Dated = buildRepoDatedPoints(repoHist, keyPath: \.p2Count, live: p2Count, tag: "repo-p2")
            let p3Dated = buildRepoDatedPoints(repoHist, keyPath: \.p3Count, live: p3Count, tag: "repo-p3")
            let p0Series = p0Dated.map(\.value)
            let p1Series = p1Dated.map(\.value)
            let p2Series = p2Dated.map(\.value)
            let p3Series = p3Dated.map(\.value)
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4), spacing: 10) {
                priorityHeroCard(
                    tier: "P0",
                    title: english ? "Critical" : "緊急対応",
                    count: p0Count,
                    sharePct: Double(p0Count) * 100.0 / Double(repoTotal),
                    subtitle: english ? "Secrets / Malware" : "シークレット漏洩 / マルウェア",
                    statusBadge: p0Badge.0,
                    statusIsPositive: p0Badge.1,
                    symbol: "flame.fill",
                    accent: SemanticColors.tierAccent("P0"),
                    textTint: SemanticColors.tierColor("P0"),
                    trendSeries: p0Series,
                    datedTrend: p0Dated,
                    isSelected: repoAuditTierFilter == "P0",
                    showReverify: true,
                    onReverify: { Task { await rescanSingleRepository(repo) } },
                    isReverifyingOverride: repoAuditRescanning,
                    repoScope: repo.name
                ) {
                    repoAuditTierFilter = repoAuditTierFilter == "P0" ? "ALL" : "P0"
                }
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(repoAuditTierFilter == "P0" ? SemanticColors.tierColor("P0") : .clear, lineWidth: 1.5))

                priorityHeroCard(
                    tier: "P1",
                    title: english ? "High" : "最優先",
                    count: p1Count,
                    sharePct: Double(p1Count) * 100.0 / Double(repoTotal),
                    subtitle: english ? "KEV / RCE / Auth" : "KEV / RCE / 認証バイパス",
                    statusBadge: p1Badge.0,
                    statusIsPositive: p1Badge.1,
                    symbol: "exclamationmark.triangle.fill",
                    accent: SemanticColors.tierAccent("P1"),
                    textTint: SemanticColors.tierColor("P1"),
                    trendSeries: p1Series,
                    datedTrend: p1Dated,
                    isSelected: repoAuditTierFilter == "P1",
                    showReverify: true,
                    onReverify: { Task { await rescanSingleRepository(repo) } },
                    isReverifyingOverride: repoAuditRescanning,
                    repoScope: repo.name
                ) {
                    repoAuditTierFilter = repoAuditTierFilter == "P1" ? "ALL" : "P1"
                }
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(repoAuditTierFilter == "P1" ? SemanticColors.tierColor("P1") : .clear, lineWidth: 1.5))

                priorityHeroCard(
                    tier: "P2",
                    title: english ? "Medium" : "計画対応",
                    count: p2Count,
                    sharePct: Double(p2Count) * 100.0 / Double(repoTotal),
                    subtitle: english ? "CI/CD / IaC / EOL" : "CI/CD / IaC / EOL",
                    statusBadge: p2Badge.0,
                    statusIsPositive: p2Badge.1,
                    symbol: "wrench.and.screwdriver.fill",
                    accent: SemanticColors.tierAccent("P2"),
                    textTint: SemanticColors.tierColor("P2"),
                    trendSeries: p2Series,
                    datedTrend: p2Dated,
                    isSelected: repoAuditTierFilter == "P2",
                    showReverify: true,
                    onReverify: { Task { await rescanSingleRepository(repo) } },
                    isReverifyingOverride: repoAuditRescanning,
                    repoScope: repo.name
                ) {
                    repoAuditTierFilter = repoAuditTierFilter == "P2" ? "ALL" : "P2"
                }
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(repoAuditTierFilter == "P2" ? SemanticColors.tierColor("P2") : .clear, lineWidth: 1.5))

                priorityHeroCard(
                    tier: "P3",
                    title: english ? "Low" : "低優先",
                    count: p3Count,
                    sharePct: Double(p3Count) * 100.0 / Double(repoTotal),
                    subtitle: english ? "Dev Tools / Info" : "開発ツール / 情報",
                    statusBadge: p3Badge.0,
                    statusIsPositive: p3Badge.1,
                    symbol: "info.circle.fill",
                    accent: SemanticColors.tierAccent("P3"),
                    textTint: SemanticColors.tierColor("P3"),
                    trendSeries: p3Series,
                    datedTrend: p3Dated,
                    isSelected: repoAuditTierFilter == "P3",
                    showReverify: true,
                    onReverify: { Task { await rescanSingleRepository(repo) } },
                    isReverifyingOverride: repoAuditRescanning,
                    repoScope: repo.name
                ) {
                    repoAuditTierFilter = repoAuditTierFilter == "P3" ? "ALL" : "P3"
                }
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(repoAuditTierFilter == "P3" ? SemanticColors.tierColor("P3") : .clear, lineWidth: 1.5))
            }

            // Control bar: status filter, grouped/list switcher, search, batch copy menu
            HStack(spacing: 10) {
                Picker("", selection: $repoAuditRequestFilter) {
                    Text(english ? "All" : "すべて").tag("all")
                    Text(english ? "Unrequested" : "未依頼").tag("unrequested")
                    Text(english ? "Requested" : "依頼済").tag("requested")
                    Text(english ? "Not detected (\(resolvedRecords.count))" : "再検出なし (\(resolvedRecords.count))").tag("resolved")
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()

                if !isResolvedTab {
                    Picker("", selection: $repoAuditGrouped) {
                        Text(english ? "Grouped (\(groups.count))" : "グループ (\(groups.count))").tag(true)
                        Text(english ? "List" : "一覧").tag(false)
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .fixedSize()
                }

                TextField(english ? "Filter…" : "絞り込み…", text: $repoAuditSearch)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                    .frame(minWidth: 80, maxWidth: 200)
                    .layoutPriority(-1)

                Spacer(minLength: 4)

                if isResolvedTab {
                    Button {
                        copyResolvedForAIVerification(records: resolvedRecords, tierLabel: repoAuditTierFilter)
                    } label: {
                        Label(
                            english ? "Copy for AI (\(resolvedRecords.count))" : "AI 確認用コピー (\(resolvedRecords.count)件)",
                            systemImage: "sparkles"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(resolvedRecords.isEmpty)
                } else {
                    let tierPrefix = repoAuditTierFilter == "ALL" ? "" : "\(repoAuditTierFilter) "
                    Menu {
                        Button {
                            copyDrilldownFixPrompt(for: unrequestedGroups)
                        } label: {
                            Label(
                                english
                                    ? "Copy \(tierPrefix)Unrequested Only (\(unrequestedItems.count))"
                                    : "\(tierPrefix)未依頼のみ一括コピー (\(unrequestedItems.count)件)",
                                systemImage: "doc.on.doc"
                            )
                        }
                        .disabled(unrequestedItems.isEmpty)

                        Button {
                            copyDrilldownFixPrompt(for: unrequestedGroups)
                            Task { await toggleRemediationRequest(items: unrequestedItems, requested: true) }
                        } label: {
                            Label(
                                english
                                    ? "Copy \(tierPrefix)Unrequested & Mark Requested (\(unrequestedItems.count))"
                                    : "\(tierPrefix)未依頼をコピー＋依頼済みにする (\(unrequestedItems.count)件)",
                                systemImage: "paperplane.fill"
                            )
                        }
                        .disabled(unrequestedItems.isEmpty)

                        Divider()

                        Button {
                            copyDrilldownFixPrompt(for: groups)
                        } label: {
                            Label(
                                english
                                    ? "Copy All \(tierPrefix)Visible (\(filteredItems.count))"
                                    : "表示中の\(tierPrefix)すべてをコピー (\(filteredItems.count)件)",
                                systemImage: "doc.on.doc.fill"
                            )
                        }
                        .disabled(groups.isEmpty)

                        Divider()

                        ForEach(["P0", "P1", "P2", "P3"], id: \.self) { t in
                            let tItems = repoAuditItems.filter { $0.tier == t }
                            if !tItems.isEmpty {
                                Button {
                                    copyDrilldownFixPrompt(for: groupedDrilldownItems(tItems))
                                } label: {
                                    Label(
                                        english ? "Copy \(t) Fix Requests (\(tItems.count))" : "\(t) の修正依頼をコピー (\(tItems.count)件)",
                                        systemImage: "doc.on.doc"
                                    )
                                }
                            }
                        }
                    } label: {
                        if drilldownCopyNotice != nil {
                            Label(
                                english ? "Copied" : "コピー済",
                                systemImage: "checkmark.circle.fill"
                            )
                        } else {
                            Label(
                                unrequestedItems.isEmpty
                                    ? (english ? "Copy \(tierPrefix)Fix Requests" : "\(tierPrefix)修正依頼コピー")
                                    : (english ? "Copy \(tierPrefix)Unrequested (\(unrequestedItems.count))" : "\(tierPrefix)未依頼コピー (\(unrequestedItems.count))"),
                                systemImage: "doc.on.doc"
                            )
                        }
                    } primaryAction: {
                        if !unrequestedItems.isEmpty {
                            copyDrilldownFixPrompt(for: unrequestedGroups)
                        } else {
                            copyDrilldownFixPrompt(for: groups)
                        }
                    }
                    .menuStyle(.borderedButton)
                    .tint(drilldownCopyNotice != nil ? SemanticColors.role("successText") : nil)
                    .controlSize(.small)
                    .disabled(groups.isEmpty && unrequestedItems.isEmpty && repoAuditItems.isEmpty)
                }
            }

            if !repoAuditItems.isEmpty && !isResolvedTab {
                HStack(spacing: 14) {
                    HStack(spacing: 4) {
                        Image(systemName: "paperplane")
                        Text(english ? "Mark requested (tracks elapsed days)" : "依頼済みにする（経過日数を追跡）")
                    }
                    if repo.name.contains("/") {
                        HStack(spacing: 4) {
                            Image(systemName: "exclamationmark.circle")
                            Text(english ? "Create GitHub Issue" : "GitHub Issue を起票")
                        }
                    }
                    Spacer()
                }
                .uiFont(.caption2)
                .foregroundStyle(.secondary)
            }

            Divider()

            // Findings list (native SwiftUI ScrollView — never jumps to top on background scan)
            if repoAuditLoading && repoAuditItems.isEmpty {
                ProgressView(english ? "Loading audit findings…" : "監査結果を読み込み中…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if isResolvedTab {
                if resolvedRecords.isEmpty {
                    ContentUnavailableView(
                        english ? "No undetected findings yet" : "再検出なしの指摘はまだありません",
                        systemImage: "checkmark.seal"
                    )
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 8) {
                            ForEach(resolvedRecords) { rec in
                                let badge = rec.indexCode.isEmpty ? rec.tier : rec.indexCode
                                HStack(alignment: .top, spacing: 10) {
                                    Text(badge)
                                        .uiFont(.caption2.monospaced().bold())
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(SemanticColors.role("successText").opacity(0.18), in: Capsule())
                                        .foregroundStyle(SemanticColors.role("successText"))
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(localizedFindingTitle(rec.title))
                                            .uiFont(.subheadline.weight(.semibold))
                                            .lineLimit(2)
                                        Text(rec.file)
                                            .uiFont(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    Button {
                                        copyResolvedForAIVerification(records: [rec], tierLabel: rec.tier)
                                    } label: {
                                        Label(english ? "Copy for AI" : "AI確認コピー", systemImage: "sparkles")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                                .padding(10)
                                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                                .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.45)))
                            }
                        }
                        .padding(.bottom, 20)
                    }
                }
            } else if filteredItems.isEmpty {
                ContentUnavailableView(
                    english ? "No matching findings" : "該当する指摘はありません",
                    systemImage: "checkmark.shield"
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if repoAuditGrouped {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 10) {
                        ForEach(groups) { group in
                            if group.items.count == 1, let singleItem = group.items.first {
                                // Single-item finding: render directly as a clean 1-row card without redundant group wrapper
                                nativeRepoAuditItemRow(singleItem, showTitle: true, repoFullName: repo.name)
                                    .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.45)))
                            } else {
                            let isExpanded = expandedRepoAuditGroups.contains(group.id)
                            let reqMatches = group.items.compactMap { remediationRequests[$0.fingerprint] }.filter { $0.status == "requested" }
                            let allRequested = !group.items.isEmpty && reqMatches.count == group.items.count
                            let maxElapsed = reqMatches.map(\.elapsedDays).max() ?? 0
                            VStack(alignment: .leading, spacing: 0) {
                                HStack(spacing: 8) {
                                    Button {
                                        if isExpanded {
                                            expandedRepoAuditGroups.remove(group.id)
                                        } else {
                                            expandedRepoAuditGroups.insert(group.id)
                                        }
                                    } label: {
                                        HStack(spacing: 6) {
                                            Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                                                .uiFont(.caption.weight(.semibold))
                                                .foregroundStyle(.secondary)
                                                .frame(width: 12)
                                            Text(group.tier)
                                                .uiFont(.caption2.bold())
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(group.tierColor.opacity(0.18), in: Capsule())
                                                .foregroundStyle(group.tierColor)
                                        }
                                    }
                                    .buttonStyle(.plain)

                                    Button {
                                        riskGuideGroupID = (riskGuideGroupID == group.id) ? nil : group.id
                                    } label: {
                                        HStack(spacing: 5) {
                                            Text(localizedFindingTitle(group.title))
                                                .uiFont(.subheadline.weight(.semibold))
                                                .lineLimit(2)
                                                .multilineTextAlignment(.leading)
                                            Image(systemName: "info.circle")
                                                .uiFont(.caption)
                                                .foregroundStyle(SemanticColors.role("infoText"))
                                        }
                                    }
                                    .buttonStyle(.plain)
                                    .popover(
                                        isPresented: Binding(
                                            get: { riskGuideGroupID == group.id },
                                            set: { if !$0 && riskGuideGroupID == group.id { riskGuideGroupID = nil } }
                                        ),
                                        arrowEdge: .bottom
                                    ) {
                                        if let rep = group.items.first {
                                            riskGuidePopoverView(for: rep, itemCount: group.items.count, repoCount: 1)
                                        }
                                    }

                                    Spacer()

                                    if !reqMatches.isEmpty {
                                        let badgeColor: Color = maxElapsed >= 3 ? SemanticColors.role("warningText") : SemanticColors.role("infoText")
                                        let badgeText = allRequested
                                            ? (maxElapsed >= 1 ? (english ? "Requested (\(maxElapsed)d)" : "依頼済 (\(maxElapsed)日)") : (english ? "Requested" : "依頼済"))
                                            : (english ? "\(reqMatches.count)/\(group.items.count) req" : "\(reqMatches.count)/\(group.items.count) 依頼済")
                                        Text(badgeText)
                                            .uiFont(.caption2.bold())
                                            .padding(.horizontal, 7)
                                            .padding(.vertical, 2)
                                            .background(badgeColor.opacity(0.18), in: Capsule())
                                            .foregroundStyle(badgeColor)
                                    }
                                    Text(english ? "\(group.items.count) items" : "\(group.items.count)件")
                                        .uiFont(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)

                                    Button {
                                        if allRequested {
                                            pendingUnmarkItems = group.items
                                        } else {
                                            Task { await toggleRemediationRequest(items: group.items, requested: true) }
                                        }
                                    } label: {
                                        Image(systemName: allRequested ? "checkmark.circle.fill" : "paperplane")
                                            .foregroundStyle(allRequested ? SemanticColors.role("infoText") : .secondary)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                    .help(allRequested ? (english ? "Unmark requested" : "依頼済みを解除") : (english ? "Mark as requested" : "依頼済みにする"))

                                    if repo.name.contains("/") {
                                        Button {
                                            Task { await createGitHubIssue(for: group, repo: repo.name) }
                                        } label: {
                                            if creatingIssueGroupID == group.id {
                                                ProgressView().controlSize(.small)
                                            } else {
                                                Image(systemName: "exclamationmark.circle")
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                        .disabled(creatingIssueGroupID != nil)
                                        .help(english ? "Create GitHub Issue via gh CLI and mark as requested" : "GitHub Issue を起票して依頼済みに記録")
                                    }

                                    Button {
                                        copyDrilldownFixPrompt(for: [group])
                                    } label: {
                                        Label(english ? "Copy (\(group.items.count))" : "まとめてコピー (\(group.items.count)件)", systemImage: "doc.on.doc")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 10)
                                .background(Color(nsColor: .controlBackgroundColor))

                                if isExpanded {
                                    Divider()
                                    VStack(alignment: .leading, spacing: 0) {
                                        ForEach(group.items) { item in
                                            nativeRepoAuditItemRow(item)
                                            if item.id != group.items.last?.id {
                                                Divider().padding(.leading, 14)
                                            }
                                        }
                                    }
                                    .background(Color(nsColor: .windowBackgroundColor).opacity(0.45))
                                }
                            }
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.45)))
                            }
                        }
                    }
                    .padding(.bottom, 20)
                }
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(filteredItems) { item in
                            nativeRepoAuditItemRow(item, showTitle: true, repoFullName: repo.name)
                                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                                .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.45)))
                        }
                    }
                    .padding(.bottom, 20)
                }
            }
        }
        .padding(.top, 16)
        .padding(.horizontal, 24)
        .padding(.bottom, 16)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .overlay(alignment: .bottom) {
            if let notice = drilldownCopyNotice {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(SemanticColors.role("successText"))
                    Text(notice)
                        .uiFont(.caption.weight(.medium))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(.regularMaterial, in: Capsule())
                .overlay(Capsule().stroke(.separator.opacity(0.5)))
                .shadow(color: .black.opacity(0.25), radius: 8, y: 3)
                .padding(.bottom, 14)
                .transition(.opacity.combined(with: .move(edge: .bottom)))
            }
        }
        .task(id: repo.id) {
            await loadNativeRepoAudit(diagramId: repo.id, force: false)
        }
    }

    @ViewBuilder
    private func nativeRepoAuditItemRow(_ item: DrilldownFindingItem, showTitle: Bool = false, repoFullName: String? = nil) -> some View {
        let rec = remediationRequests[item.fingerprint]
        let isReq = rec?.status == "requested"
        let isDetailOpen = expandedRepoAuditItemIDs.contains(item.id)
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(item.indexCode.isEmpty ? item.tier : item.indexCode)
                            .uiFont(.caption2.monospaced().bold())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(item.tierColor.opacity(0.16), in: RoundedRectangle(cornerRadius: 4))
                            .foregroundStyle(item.tierColor)
                        if showTitle {
                            Text(localizedFindingTitle(item.title))
                                .uiFont(.subheadline.weight(.semibold))
                                .lineLimit(2)
                        }
                        if let rec, isReq {
                            let col: Color = rec.elapsedDays >= 3 ? SemanticColors.role("warningText") : SemanticColors.role("infoText")
                            Text(rec.elapsedDays >= 1
                                ? (english ? "Requested \(rec.elapsedDays)d ago" : "依頼済 \(rec.elapsedDays)日経過")
                                : (english ? "Requested" : "依頼済"))
                                .uiFont(.caption2.bold())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(col.opacity(0.16), in: Capsule())
                                .foregroundStyle(col)
                        }
                    }
                    Text(item.file.isEmpty ? item.title : item.file)
                        .uiFont(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    if !item.reason.isEmpty {
                        Text(localizedPriorityReason(item.reason))
                            .uiFont(.caption2)
                            .foregroundStyle(.tertiary)
                            .lineLimit(2)
                    }
                }
                Spacer()
                HStack(spacing: 6) {
                    Button {
                        if isReq {
                            pendingUnmarkItems = [item]
                        } else {
                            Task { await toggleRemediationRequest(items: [item], requested: true) }
                        }
                    } label: {
                        Image(systemName: isReq ? "checkmark.circle.fill" : "paperplane")
                            .foregroundStyle(isReq ? SemanticColors.role("infoText") : .secondary)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .help(isReq ? (english ? "Unmark requested" : "依頼済みを解除") : (english ? "Mark as requested" : "依頼済みにする"))

                    if let rName = repoFullName, rName.contains("/") {
                        Button {
                            let singleGroups = groupedDrilldownItems([item])
                            if let g = singleGroups.first {
                                Task { await createGitHubIssue(for: g, repo: rName) }
                            }
                        } label: {
                            Image(systemName: "exclamationmark.circle")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(creatingIssueGroupID != nil)
                        .help(english ? "Create GitHub Issue via gh CLI and mark as requested" : "GitHub Issue を起票して依頼済みに記録")
                    }

                    Button {
                        let singleGroup = groupedDrilldownItems([item])
                        copyDrilldownFixPrompt(for: singleGroup)
                    } label: {
                        Label(english ? "Copy" : "依頼コピー", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button {
                        runCrossCheck(for: item)
                    } label: {
                        Label(english ? "Verify" : "AI検証", systemImage: "checkmark.seal")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button {
                        if isDetailOpen {
                            expandedRepoAuditItemIDs.remove(item.id)
                        } else {
                            expandedRepoAuditItemIDs.insert(item.id)
                        }
                    } label: {
                        Text(isDetailOpen ? (english ? "Hide" : "閉じる") : (english ? "Details" : "詳細"))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            if isDetailOpen {
                inlineFindingDetailBlock(item)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
    }

    private func verificationStateLabel(_ state: String) -> String {
        switch state {
        case "dep_version_unconfirmed": return english ? "Dep. Unconfirmed" : "依存バージョン未確認"
        case "scanner_failed": return english ? "Scanner Failed" : "スキャナー実行失敗"
        case "ai_review_pending": return english ? "AI Pending" : "AI検証未完了"
        case "tool_missing": return english ? "Tool Missing" : "ツール不足"
        case "github_permission_missing": return english ? "GitHub Perm." : "GitHub権限不足"
        case "external_system_pending": return english ? "External Check" : "外部システム確認待ち"
        case "manual_review_needed": return english ? "Manual Review" : "手動確認が必要"
        case "technically_unverifiable": return english ? "Unverifiable" : "技術的に検証不可"
        case "auto_reverify_ready": return english ? "Auto-Reverify Ready" : "自動再検証可能"
        case "reverify_queued": return english ? "Queued" : "再検証待ち"
        case "reverify_running": return english ? "Reverifying" : "再検証中"
        case "investigating": return english ? "Investigating" : "原因調査中"
        default: return english ? "Verified" : "検証済み"
        }
    }

    private func verificationStateColor(_ state: String) -> Color {
        switch state {
        case "dep_version_unconfirmed", "scanner_failed", "ai_review_pending", "tool_missing", "auto_reverify_ready", "reverify_queued", "reverify_running":
            return .orange
        case "github_permission_missing", "external_system_pending":
            return Color(red: 0.35, green: 0.56, blue: 0.96)
        case "manual_review_needed", "technically_unverifiable":
            return .purple
        default:
            return SemanticColors.role("successText")
        }
    }

    @ViewBuilder
    private func verifiabilityBadge(for item: DrilldownFindingItem) -> some View {
        let state = item.normalizedVerificationState
        if item.isUnverifiable {
            let color = verificationStateColor(state)
            let icon: String = {
                switch state {
                case "dep_version_unconfirmed": return "shippingbox"
                case "scanner_failed": return "exclamationmark.triangle"
                case "ai_review_pending": return "sparkles"
                case "tool_missing": return "wrench.and.screwdriver"
                case "github_permission_missing": return "lock.shield"
                case "external_system_pending": return "network"
                default: return "nosign"
                }
            }()
            Label(verificationStateLabel(state), systemImage: icon)
                .uiFont(.caption2.weight(.semibold))
                .padding(.horizontal, 6)
                .padding(.vertical, 1)
                .background(color.opacity(0.18), in: Capsule())
                .foregroundStyle(color)
                .help(item.verifiabilityUnblock.isEmpty ? item.verifiabilityReason : item.verifiabilityUnblock)
        }
    }

    private func openRuntimeForMissingTools(tool: String? = nil) {
        drilldownFilter = nil
        highlightRuntimeToolId = (tool?.isEmpty == false) ? tool : nil
        focusRuntimeScanners = true
        showPage(.system)
    }

    private func githubSettingsURL(for item: DrilldownFindingItem) -> URL? {
        let base = item.repoUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        let repoSlug: String
        if base.hasPrefix("https://github.com/") {
            repoSlug = String(base.dropFirst("https://github.com/".count))
                .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                .replacingOccurrences(of: ".git", with: "")
        } else if item.repoName.contains("/") {
            repoSlug = item.repoName.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        } else {
            return nil
        }
        guard !repoSlug.isEmpty else { return nil }
        let suffix = item.file.lowercased().contains(".github/workflows") ? "/settings/actions" : "/settings/branches"
        return URL(string: "https://github.com/\(repoSlug)\(suffix)")
    }

    @ViewBuilder
    private func verifiabilityInlineNote(for item: DrilldownFindingItem) -> some View {
        let state = item.normalizedVerificationState
        if item.isUnverifiable {
            let tint = verificationStateColor(state)
            HStack(alignment: .center, spacing: 6) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("【\(verificationStateLabel(state))】" + (item.verifiabilityReason.isEmpty ? item.verifiabilityUnblock : item.verifiabilityReason))
                        .uiFont(.caption2)
                        .foregroundStyle(state == "manual_review_needed" || state == "technically_unverifiable" ? .secondary : tint)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 6)
                switch state {
                case "scanner_failed":
                    Button(english ? "Error Details" : "エラー詳細") {
                        scannerErrorDetailItemID = (scannerErrorDetailItemID == item.id) ? nil : item.id
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .popover(isPresented: Binding(
                        get: { scannerErrorDetailItemID == item.id },
                        set: { if !$0 && scannerErrorDetailItemID == item.id { scannerErrorDetailItemID = nil } }
                    )) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text(english ? "Scanner Failure Details" : "スキャナー実行エラー詳細")
                                .uiFont(.headline)
                            Text(item.verifiabilityReason.isEmpty ? "-" : item.verifiabilityReason)
                                .uiFont(.callout)
                            if !item.verifiabilityUnblock.isEmpty {
                                Text(item.verifiabilityUnblock)
                                    .uiFont(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(14)
                        .frame(width: 360, alignment: .leading)
                    }
                    Button(english ? "Re-scan" : "再検査") {
                        Task { await startRecoveryJob(mode: "scanner_failed", tier: item.tier, targetRepo: item.repoName, localOnly: false) }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.mini)
                    .disabled(recoveryRunning)

                case "ai_review_pending":
                    Button(english ? "Re-verify with Local AI" : "ローカルAIで再検証") {
                        Task { await startRecoveryJob(mode: "ai_pending", tier: item.tier, targetRepo: item.repoName, localOnly: true) }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.mini)
                    .disabled(recoveryRunning)

                case "dep_version_unconfirmed":
                    Button(english ? "Re-check Lockfile" : "依存関係を再確認") {
                        Task { await startRecoveryJob(mode: "lockfile", tier: item.tier, targetRepo: item.repoName, localOnly: false) }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.mini)
                    .disabled(recoveryRunning)

                case "github_permission_missing":
                    Button(english ? "Required Permissions" : "必要な権限を確認") {
                        githubPermInfoItemID = (githubPermInfoItemID == item.id) ? nil : item.id
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .popover(isPresented: Binding(
                        get: { githubPermInfoItemID == item.id },
                        set: { if !$0 && githubPermInfoItemID == item.id { githubPermInfoItemID = nil } }
                    )) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text(english ? "Required Read-Only GitHub Permissions" : "必要な GitHub 読み取り専用権限")
                                .uiFont(.headline)
                            Text(english
                                 ? "RepoAUDT never modifies GitHub settings. Read-only access to Administration / Branch Protection / Actions Permissions is needed to verify this automatically."
                                 : "RepoAUDT は GitHub 設定を自動変更しません。自動確認には Administration / Branch Protection / Actions Permissions の読み取り権限が必要です。")
                                .uiFont(.caption)
                                .foregroundStyle(.secondary)
                            Button(english ? "Re-check via API" : "API で再確認") {
                                githubPermInfoItemID = nil
                                Task { await startRecoveryJob(mode: "github_admin", tier: item.tier, targetRepo: item.repoName, localOnly: false) }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(recoveryRunning)
                        }
                        .padding(14)
                        .frame(width: 360, alignment: .leading)
                    }
                    if let ghUrl = githubSettingsURL(for: item) {
                        Button(english ? "Open GitHub Settings" : "GitHub設定を開く") {
                            NSWorkspace.shared.open(ghUrl)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }

                case "external_system_pending":
                    Button(english ? "Copy Request" : "確認依頼をコピー") {
                        let reqText = """
                        [\(item.tier)] \(item.repoName) · \(item.file)
                        \(item.title)
                        - 確認対象: 外部 API / DB / CMS 側のサニタイズ・権限制御
                        - 根拠不足: \(item.verifiabilityReason)
                        - 安全判断条件: 出力側エスケープ・CSP・書き込み認可が保証されていること
                        """
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(reqText, forType: .string)
                        withAnimation { drilldownCopyNotice = english ? "Copied external check request" : "外部確認依頼をコピーしました" }
                        Task {
                            try? await Task.sleep(nanoseconds: 2_200_000_000)
                            await MainActor.run { drilldownCopyNotice = nil }
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    Button(english ? "Record Result" : "確認結果を記録") {
                        externalReviewStatus = "verified"
                        externalReviewReviewer = ""
                        externalReviewEvidence = ""
                        externalReviewTarget = item
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)

                case "tool_missing":
                    let toolLabel = item.recoveryTool.isEmpty ? (english ? "Tool" : "ツール") : item.recoveryTool
                    Button(english ? "Install \(toolLabel)" : "\(toolLabel)をインストール") {
                        openRuntimeForMissingTools(tool: item.recoveryTool)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.mini)

                default:
                    EmptyView()
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .background(tint.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
        }
    }

    @ViewBuilder
    private func recoveryControlPanel(tierScopedItems: [DrilldownFindingItem], filter: DashboardDrilldownFilter) -> some View {
        let unverifiable = tierScopedItems.filter(\.isUnverifiable)
        let causeOrder = [
            "dep_version_unconfirmed",
            "scanner_failed",
            "ai_review_pending",
            "tool_missing",
            "github_permission_missing",
            "external_system_pending",
            "manual_review_needed",
            "technically_unverifiable",
        ]
        let causeCounts: [(String, Int)] = causeOrder.compactMap { code in
            let cnt = unverifiable.filter { $0.normalizedVerificationState == code }.count
            return cnt > 0 ? (code, cnt) : nil
        }
        let autoCount = unverifiable.filter {
            ["dep_version_unconfirmed", "scanner_failed", "ai_review_pending", "github_permission_missing"].contains($0.normalizedVerificationState)
        }.count
        let aiCount = unverifiable.filter { $0.normalizedVerificationState == "ai_review_pending" }.count
        let failCount = unverifiable.filter { $0.normalizedVerificationState == "scanner_failed" }.count
        let manualCount = unverifiable.filter {
            ["external_system_pending", "github_permission_missing", "manual_review_needed", "technically_unverifiable"].contains($0.normalizedVerificationState)
        }.count
        let tierParam = filter.tier ?? (drilldownSubTierFilter == "ALL" ? "ALL" : drilldownSubTierFilter)

        if !unverifiable.isEmpty || recoveryRunning || recoveryLastDiff != nil {
            VStack(alignment: .leading, spacing: 8) {
                if !causeCounts.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            let allSel = drilldownCauseFilter == "ALL"
                            Button {
                                drilldownCauseFilter = "ALL"
                            } label: {
                                Text(english ? "All Causes (\(unverifiable.count))" : "原因すべて (\(unverifiable.count))")
                                    .uiFont(.caption2.monospacedDigit().weight(allSel ? .bold : .medium))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(allSel ? Color.accentColor.opacity(0.22) : Color(nsColor: .controlBackgroundColor), in: Capsule())
                                    .overlay(Capsule().stroke(allSel ? Color.accentColor : Color.secondary.opacity(0.25), lineWidth: 1))
                                    .foregroundStyle(allSel ? Color.accentColor : .secondary)
                            }
                            .buttonStyle(.plain)

                            ForEach(causeCounts, id: \.0) { code, cnt in
                                let isSel = drilldownCauseFilter == code
                                let tint = verificationStateColor(code)
                                Button {
                                    drilldownCauseFilter = isSel ? "ALL" : code
                                    if !isSel && drilldownRequestFilter != "unverifiable" && drilldownRequestFilter != "all" {
                                        drilldownRequestFilter = "all"
                                    }
                                } label: {
                                    Text("\(verificationStateLabel(code)) \(cnt)")
                                        .uiFont(.caption2.monospacedDigit().weight(isSel ? .bold : .medium))
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(isSel ? tint.opacity(0.22) : tint.opacity(0.08), in: Capsule())
                                        .overlay(Capsule().stroke(isSel ? tint : tint.opacity(0.35), lineWidth: 1))
                                        .foregroundStyle(tint)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }

                HStack(spacing: 8) {
                    Button {
                        Task { await startRecoveryJob(mode: "all_auto", tier: tierParam, targetRepo: "", localOnly: false) }
                    } label: {
                        Label(
                            english ? "Run All Auto-Reverify (\(autoCount))" : "自動再検証できる項目をすべて実行 (\(autoCount))",
                            systemImage: "bolt.shield"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(recoveryRunning || autoCount == 0)

                    Button {
                        Task { await startRecoveryJob(mode: "ai_pending", tier: tierParam, targetRepo: "", localOnly: false) }
                    } label: {
                        Label(
                            english ? "Retry AI Pending (\(aiCount))" : "AI検証未完了を再実行 (\(aiCount))",
                            systemImage: "sparkles"
                        )
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(recoveryRunning || aiCount == 0)

                    Button {
                        Task { await startRecoveryJob(mode: "scanner_failed", tier: tierParam, targetRepo: "", localOnly: false) }
                    } label: {
                        Label(
                            english ? "Retry Scan Failures (\(failCount))" : "検査失敗を再実行 (\(failCount))",
                            systemImage: "arrow.clockwise"
                        )
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(recoveryRunning || failCount == 0)

                    Button {
                        Task { await copyManualConfirmationRequests(tier: tierParam) }
                    } label: {
                        Label(
                            english ? "Copy Manual Checks (\(manualCount))" : "手動確認依頼をまとめてコピー (\(manualCount))",
                            systemImage: "doc.on.clipboard"
                        )
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(manualCount == 0)
                    Spacer(minLength: 0)
                }

                if recoveryRunning {
                    HStack(spacing: 10) {
                        ProgressView()
                            .controlSize(.small)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(
                                (english ? "Re-verifying: " : "自動再検証中: ")
                                + (recoveryCurrentRepo.isEmpty ? "..." : recoveryCurrentRepo)
                            )
                            .uiFont(.caption.weight(.semibold))
                            Text(
                                english
                                    ? "Done \(recoveryCompleted)/\(max(recoveryTotal, recoveryCompleted)) · OK \(recoverySucceeded) · Failed \(recoveryFailed) · Remaining \(recoveryRemaining)"
                                    : "完了 \(recoveryCompleted)/\(max(recoveryTotal, recoveryCompleted)) · 成功 \(recoverySucceeded) · 失敗 \(recoveryFailed) · 残り \(recoveryRemaining)"
                            )
                            .uiFont(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(english ? "Cancel" : "キャンセル") {
                            Task { await cancelRecoveryJobAction() }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                    .padding(8)
                    .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                } else if let diff = recoveryLastDiff {
                    HStack(alignment: .top, spacing: 14) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(english ? "Re-verification Summary" : "再検証結果サマリー")
                                .uiFont(.caption.weight(.bold))
                            HStack(spacing: 16) {
                                Text("\(english ? "Before" : "再検証前") \(diff.beforeUnverifiable)件")
                                Text("\(english ? "Became Verifiable" : "検証可能化") \(diff.becameVerifiable)件")
                                    .foregroundStyle(SemanticColors.role("successText"))
                                    .fontWeight(.semibold)
                                Text("\(english ? "Still Unconfirmed" : "引き続き未確認") \(diff.stillUnconfirmed)件")
                                    .foregroundStyle(.orange)
                                Text("\(english ? "Not Re-detected" : "再検出なし") \(diff.notDetected)件")
                                    .foregroundStyle(.secondary)
                                Text("\(english ? "Failed" : "実行失敗") \(diff.executionFailed)件")
                                    .foregroundStyle(diff.executionFailed > 0 ? SemanticColors.role("dangerText") : .secondary)
                            }
                            .uiFont(.caption.monospacedDigit())
                        }
                        Spacer()
                        Button {
                            recoveryLastDiff = nil
                        } label: {
                            Image(systemName: "xmark")
                                .uiFont(.caption2)
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                    }
                    .padding(9)
                    .background(SemanticColors.role("successText").opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(SemanticColors.role("successText").opacity(0.3), lineWidth: 1))
                } else if !recoveryStatusMessage.isEmpty {
                    Text(recoveryStatusMessage)
                        .uiFont(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(10)
            .background(Color(nsColor: .controlBackgroundColor).opacity(0.55), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.secondary.opacity(0.18), lineWidth: 1))
        }
    }

    private func startRecoveryJob(mode: String, tier: String, targetRepo: String, localOnly: Bool) async {
        guard backend.isReady, let url = URL(string: "http://127.0.0.1:\(backend.port)/api/recovery/run") else { return }
        await MainActor.run {
            recoveryRunning = true
            recoveryStatusMessage = ""
            recoveryCurrentRepo = targetRepo.isEmpty ? (english ? "Preparing..." : "準備中...") : targetRepo
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let payload: [String: Any] = [
            "mode": mode,
            "tier": tier,
            "target_repo": targetRepo,
            "local_only": localOnly,
        ]
        req.httpBody = try? JSONSerialization.data(withJSONObject: payload)
        do {
            let (data, _) = try await URLSession.shared.data(for: req)
            if let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
               let job = json["job"] as? [String: Any] {
                applyRecoveryJobJSON(job)
            }
            await pollRecoveryJobUntilDone()
        } catch {
            await MainActor.run {
                recoveryRunning = false
                recoveryStatusMessage = error.localizedDescription
            }
        }
    }

    private func pollRecoveryJobUntilDone() async {
        guard let statusURL = URL(string: "http://127.0.0.1:\(backend.port)/api/recovery/status") else { return }
        while true {
            try? await Task.sleep(nanoseconds: 900_000_000)
            guard let (data, _) = try? await URLSession.shared.data(from: statusURL),
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let job = json["job"] as? [String: Any] else {
                break
            }
            applyRecoveryJobJSON(job)
            let running = (job["running"] as? Bool) ?? false
            if !running {
                break
            }
        }
        if let filter = drilldownFilter {
            openDrilldown(tier: filter.tier, title: filter.title)
        }
        await refreshAspmPortfolio()
    }

    @MainActor
    private func applyRecoveryJobJSON(_ job: [String: Any]) {
        recoveryRunning = (job["running"] as? Bool) ?? false
        recoveryCurrentRepo = (job["current_repo"] as? String) ?? ""
        recoveryCompleted = (job["completed"] as? Int) ?? 0
        recoverySucceeded = (job["succeeded"] as? Int) ?? 0
        recoveryFailed = (job["failed"] as? Int) ?? 0
        recoveryRemaining = (job["remaining"] as? Int) ?? 0
        recoveryTotal = (job["total"] as? Int) ?? 0
        if let diff = job["diff"] as? [String: Any] {
            recoveryLastDiff = RecoveryDiffSummary(
                beforeUnverifiable: (diff["before_unverifiable"] as? Int) ?? 0,
                becameVerifiable: (diff["became_verifiable"] as? Int) ?? 0,
                stillUnconfirmed: (diff["still_unconfirmed"] as? Int) ?? 0,
                notDetected: (diff["not_detected"] as? Int) ?? 0,
                executionFailed: (diff["execution_failed"] as? Int) ?? 0
            )
        }
    }

    private func cancelRecoveryJobAction() async {
        guard let url = URL(string: "http://127.0.0.1:\(backend.port)/api/recovery/cancel") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = Data("{}".utf8)
        _ = try? await URLSession.shared.data(for: req)
    }

    private func copyManualConfirmationRequests(tier: String) async {
        guard var comps = URLComponents(string: "http://127.0.0.1:\(backend.port)/api/recovery/manual-requests") else { return }
        comps.queryItems = [
            URLQueryItem(name: "tier", value: tier),
            URLQueryItem(name: "lang", value: english ? "en" : "ja"),
        ]
        guard let url = comps.url,
              let (data, _) = try? await URLSession.shared.data(from: url),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let md = json["markdown"] as? String else { return }
        await MainActor.run {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(md, forType: .string)
            withAnimation { drilldownCopyNotice = english ? "Copied manual confirmation requests" : "手動確認依頼をまとめてコピーしました" }
        }
        try? await Task.sleep(nanoseconds: 2_400_000_000)
        await MainActor.run { drilldownCopyNotice = nil }
    }

    private func submitExternalReview(for item: DrilldownFindingItem) async {
        guard let url = URL(string: "http://127.0.0.1:\(backend.port)/api/recovery/external-review") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let payload: [String: Any] = [
            "fingerprint": item.fingerprint,
            "status": externalReviewStatus,
            "reviewer": externalReviewReviewer,
            "evidence": externalReviewEvidence,
        ]
        req.httpBody = try? JSONSerialization.data(withJSONObject: payload)
        _ = try? await URLSession.shared.data(for: req)
        await MainActor.run { externalReviewTarget = nil }
        if let filter = drilldownFilter {
            openDrilldown(tier: filter.tier, title: filter.title)
        }
        await refreshAspmPortfolio()
    }

    @ViewBuilder
    private func externalReviewSheetView(for item: DrilldownFindingItem) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(english ? "Record External System Verification" : "外部システム確認結果の記録")
                .uiFont(.title3.bold())
            Text("\(item.repoName) · \(item.file)")
                .uiFont(.caption.monospaced())
                .foregroundStyle(.secondary)
            Text(localizedFindingTitle(item.title))
                .uiFont(.subheadline.weight(.semibold))
            Picker(english ? "Result" : "確認結果", selection: $externalReviewStatus) {
                Text(english ? "Verified Safe / Mitigated" : "安全・対策済みを確認").tag("verified")
                Text(english ? "Needs Fix (Confirmed Vulnerable)" : "要修正（脆弱性を確認）").tag("needs_fix")
            }
            .pickerStyle(.segmented)
            TextField(english ? "Reviewer name" : "確認者名", text: $externalReviewReviewer)
                .textFieldStyle(.roundedBorder)
            TextField(english ? "Evidence / URL / Ticket ID" : "確認根拠（管理画面設定・チケット番号・検証メモ等）", text: $externalReviewEvidence, axis: .vertical)
                .lineLimit(3...5)
                .textFieldStyle(.roundedBorder)
            HStack {
                Spacer()
                Button(english ? "Cancel" : "キャンセル") {
                    externalReviewTarget = nil
                }
                .buttonStyle(.bordered)
                Button(english ? "Save" : "保存") {
                    Task { await submitExternalReview(for: item) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(externalReviewEvidence.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 480)
    }

    private func loadFindingSnippet(for item: DrilldownFindingItem) async {
        let key = item.id
        if let existing = findingSnippetCache[key], existing.loaded || existing.loading { return }
        await MainActor.run {
            findingSnippetCache[key] = FindingSnippetState(loading: true, loaded: false, path: "", redacted: false, lines: [], error: "")
        }
        guard backend.isReady,
              var comps = URLComponents(string: "http://127.0.0.1:\(backend.port)/api/finding/snippet") else { return }
        comps.queryItems = [
            URLQueryItem(name: "diagram_id", value: item.diagramId),
            URLQueryItem(name: "repo", value: item.repoName),
            URLQueryItem(name: "file", value: item.file),
            URLQueryItem(name: "radius", value: "6"),
        ]
        guard let url = comps.url else { return }
        do {
            let (data, _) = try await URLSession.shared.data(from: url)
            if let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                let ok = (json["ok"] as? Bool) ?? false
                let pathStr = (json["path"] as? String) ?? ""
                let redacted = (json["redacted"] as? Bool) ?? false
                let errStr = (json["error"] as? String) ?? ""
                let rawLines = (json["lines"] as? [[String: Any]]) ?? []
                let parsedLines: [FindingSnippetLine] = rawLines.compactMap { row in
                    guard let num = row["num"] as? Int, let text = row["text"] as? String else { return nil }
                    let isTgt = (row["is_target"] as? Bool) ?? false
                    return FindingSnippetLine(num: num, text: text, isTarget: isTgt)
                }
                await MainActor.run {
                    findingSnippetCache[key] = FindingSnippetState(
                        loading: false,
                        loaded: true,
                        path: pathStr,
                        redacted: redacted,
                        lines: ok ? parsedLines : [],
                        error: ok ? "" : errStr
                    )
                }
            }
        } catch {
            await MainActor.run {
                findingSnippetCache[key] = FindingSnippetState(
                    loading: false,
                    loaded: true,
                    path: "",
                    redacted: false,
                    lines: [],
                    error: english ? "Failed to load code snippet" : "コードの読み込みに失敗しました"
                )
            }
        }
    }

    private func inlineFindingDetailBlock(_ item: DrilldownFindingItem) -> some View {
        let snippet = findingSnippetCache[item.id]
        return VStack(alignment: .leading, spacing: 6) {
            if item.verifiabilityStatus == "temporary_unverifiable" && !item.verifiabilityUnblock.isEmpty {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "hourglass")
                        .uiFont(.caption2)
                        .foregroundStyle(.orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(english ? "Temporarily Unverifiable" : "一時的に検証不能")
                            .uiFont(.caption2.weight(.semibold))
                            .foregroundStyle(.orange)
                        if !item.verifiabilityReason.isEmpty {
                            Text(item.verifiabilityReason)
                                .uiFont(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Text((english ? "How to make verifiable: " : "検証可能にするには: ") + item.verifiabilityUnblock)
                            .uiFont(.caption2.weight(.medium))
                            .foregroundStyle(.primary)
                        if item.normalizedVerificationState == "tool_missing" {
                            Button {
                                openRuntimeForMissingTools(tool: item.recoveryTool)
                            } label: {
                                Label(
                                    english ? "Open Runtime & Install Missing Tools" : "実行環境を開いて不足ツールを導入・更新",
                                    systemImage: "wrench.and.screwdriver"
                                )
                                .uiFont(.caption2.weight(.semibold))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                            .padding(.top, 2)
                        }
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
            } else if item.verifiabilityStatus == "permanent_unverifiable" && !item.verifiabilityReason.isEmpty {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "nosign")
                        .uiFont(.caption2)
                        .foregroundStyle(.purple)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(english ? "Unverifiable by static audit alone" : "静的コード監査では検証不能")
                            .uiFont(.caption2.weight(.semibold))
                            .foregroundStyle(.purple)
                        Text(item.verifiabilityReason)
                            .uiFont(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.purple.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
            }

            if !item.verificationStatus.isEmpty || !item.nextVerificationStep.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        if !item.originalPriority.isEmpty {
                            Text(english ? "Scanner: \(item.originalPriority)" : "元優先度: \(item.originalPriority)")
                                .uiFont(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.secondary.opacity(0.14), in: Capsule())
                        }
                        if !item.verificationStatus.isEmpty {
                            Text(english ? "Status: \(item.verificationStatus)" : "検証状況: \(item.verificationStatus)")
                                .uiFont(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.accentColor.opacity(0.14), in: Capsule())
                        }
                        if !item.reachabilityStatus.isEmpty {
                            Text(english ? "Reachability: \(item.reachabilityStatus)" : "到達性: \(item.reachabilityStatus)")
                                .uiFont(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    if !item.verificationEvidence.isEmpty {
                        Text((english ? "Evidence: " : "根拠: ") + item.verificationEvidence.joined(separator: " · "))
                            .uiFont(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                    if !item.nextVerificationStep.isEmpty {
                        Text((english ? "Next check: " : "次に確認すること: ") + item.nextVerificationStep)
                            .uiFont(.caption2)
                            .foregroundStyle(.primary)
                            .textSelection(.enabled)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(nsColor: .controlBackgroundColor).opacity(0.65), in: RoundedRectangle(cornerRadius: 6))
            }
            if !item.description.isEmpty {
                Text(item.description)
                    .uiFont(.caption)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            } else {
                Text(english ? "No additional details recorded." : "追加の詳細情報は記録されていません。")
                    .uiFont(.caption)
                    .foregroundStyle(.tertiary)
            }
            // Surrounding source code preview (loaded on demand with secrets redacted)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Image(systemName: "chevron.left.forwardslash.chevron.right")
                        .uiFont(.caption2)
                        .foregroundStyle(.secondary)
                    Text(english ? "Surrounding Source Code" : "該当箇所の周辺コード")
                        .uiFont(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    if let s = snippet, !s.path.isEmpty {
                        Text(s.path)
                            .uiFont(.caption2.monospaced())
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    Spacer()
                    if snippet?.redacted == true {
                        Text(english ? "Secrets redacted" : "秘密値マスク済")
                            .uiFont(.caption2)
                            .foregroundStyle(.orange)
                    }
                }
                if snippet == nil || snippet?.loading == true {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.mini)
                        Text(english ? "Loading source context…" : "周辺コードを読み込み中…")
                            .uiFont(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                } else if let s = snippet, !s.lines.isEmpty {
                    ScrollView(.horizontal, showsIndicators: true) {
                        VStack(alignment: .leading, spacing: 1) {
                            ForEach(s.lines) { ln in
                                HStack(alignment: .top, spacing: 8) {
                                    Text(String(format: "%4d", ln.num))
                                        .uiFont(.caption2.monospacedDigit())
                                        .foregroundStyle(ln.isTarget ? Color.orange : .secondary.opacity(0.65))
                                        .frame(width: 36, alignment: .trailing)
                                    Text(ln.text.isEmpty ? " " : ln.text)
                                        .uiFont(.caption2.monospaced())
                                        .foregroundStyle(ln.isTarget ? .primary : .secondary)
                                        .textSelection(.enabled)
                                }
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(ln.isTarget ? Color.orange.opacity(0.16) : Color.clear, in: RoundedRectangle(cornerRadius: 3))
                            }
                        }
                        .padding(6)
                    }
                    .background(Color(nsColor: .textBackgroundColor).opacity(0.82), in: RoundedRectangle(cornerRadius: 6))
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.22), lineWidth: 1))
                } else if let err = snippet?.error, !err.isEmpty {
                    Text(err)
                        .uiFont(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
            .task(id: item.id) {
                await loadFindingSnippet(for: item)
            }
            if !item.fixCommand.isEmpty {
                HStack(spacing: 8) {
                    Text(item.fixCommand)
                        .uiFont(.caption.monospaced())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 6))
                        .textSelection(.enabled)
                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(item.fixCommand, forType: .string)
                        drilldownCopyNotice = english ? "Copied command" : "コマンドをコピーしました"
                        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { drilldownCopyNotice = nil }
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
            }
        }
        .padding(.top, 4)
        .padding(.leading, 4)
    }

    private func loadNativeRepoAudit(diagramId: String, force: Bool) async {
        let switchingRepo = repoAuditLoadedId != diagramId
        if !force && !switchingRepo && !repoAuditItems.isEmpty { return }
        await MainActor.run {
            repoAuditLoading = true
            if switchingRepo {
                repoAuditLoadedId = diagramId
                repoAuditTierFilter = "ALL"
                repoAuditRequestFilter = "all"
                repoAuditSearch = ""
                expandedRepoAuditGroups = []
                expandedRepoAuditItemIDs = []
                repoAuditItems = []
            }
        }
        defer { Task { @MainActor in repoAuditLoading = false } }
        guard let state = try? await requestJSON("/api/state"),
              let diagrams = state["diagrams"] as? [[String: Any]] else { return }
        var collected: [(item: DrilldownFindingItem, kevRank: Int, confRank: Int, sevRank: Int, epss: Double)] = []
        for d in diagrams {
            if (d["is_root"] as? Bool) == true { continue }
            let did = (d["id"] as? String) ?? ""
            if did != diagramId { continue }
            let repoName = (d["repo"] as? String) ?? (d["github_url"] as? String) ?? "Repository"
            let cr = d["coderabbit"] as? [String: Any]
            let actions = cr?["action_items"] as? [[String: Any]] ?? []
            var seen = Set<String>()
            for it in actions {
                if (it["suppressed"] as? Bool) == true { continue }
                let t = ((it["priority_tier"] as? String) ?? "P2").uppercased()
                let titleStr = (it["title"] as? String) ?? ""
                let fileStr = ((it["file"] as? String) ?? "").components(separatedBy: " (Target:").first ?? ""
                let key = "\(did)|\(titleStr)|\(fileStr)"
                if seen.contains(key) { continue }
                seen.insert(key)
                let kRank = (it["in_cisa_kev"] as? Bool) == true ? 0 : 1
                let cRank: Int = {
                    switch ((it["confidence"] as? String) ?? "medium").lowercased() {
                    case "high": return 0
                    case "medium": return 1
                    default: return 2
                    }
                }()
                let sRank: Int = {
                    switch ((it["severity"] as? String) ?? "medium").lowercased() {
                    case "critical": return 0
                    case "high": return 1
                    case "medium": return 2
                    default: return 3
                    }
                }()
                let epssVal = (it["epss_score"] as? Double) ?? 0.0
                let finding = DrilldownFindingItem(
                    id: key,
                    diagramId: did,
                    repoName: repoName,
                    tier: t,
                    title: titleStr,
                    file: fileStr,
                    reason: (it["priority_reason"] as? String) ?? "",
                    fingerprint: (it["fingerprint"] as? String) ?? "",
                    description: (it["desc"] as? String) ?? (it["description"] as? String) ?? "",
                    fixCommand: (it["fix_cmd"] as? String) ?? (it["fix_command"] as? String) ?? "",
                    originalPriority: (it["original_priority"] as? String) ?? "",
                    verificationStatus: (it["verification_status"] as? String) ?? "",
                    verificationEvidence: (it["verification_evidence"] as? [String]) ?? [],
                    nextVerificationStep: (it["next_verification_step"] as? String) ?? "",
                    reachabilityStatus: (it["reachability_status"] as? String) ?? "",
                    owaspId: (it["owasp_id"] as? String) ?? "",
                    owaspLabel: (english ? (it["owasp_label_en"] as? String) : (it["owasp_label_ja"] as? String)) ?? (it["owasp_label_ja"] as? String) ?? "",
                    owaspVersion: (it["owasp_version"] as? String) ?? owaspActiveVersion,
                    verifiabilityStatus: (it["verifiability_status"] as? String) ?? "verifiable",
                    verifiabilityReason: (english ? (it["verifiability_reason_en"] as? String) : (it["verifiability_reason_ja"] as? String)) ?? (it["verifiability_reason_ja"] as? String) ?? "",
                    verifiabilityUnblock: (english ? (it["verifiability_unblock_en"] as? String) : (it["verifiability_unblock_ja"] as? String)) ?? (it["verifiability_unblock_ja"] as? String) ?? "",
                    verificationState: (it["verification_state"] as? String) ?? "",
                    recoveryKind: (it["recovery_kind"] as? String) ?? "",
                    recoveryTool: (it["recovery_tool"] as? String) ?? "",
                    recoveryRoute: (it["recovery_route"] as? String) ?? "",
                    repoUrl: (d["url"] as? String) ?? ""
                )
                collected.append((finding, kRank, cRank, sRank, epssVal))
            }
        }
        let rank: (String) -> Int = { t in
            switch t {
            case "P0": return 0
            case "P1": return 1
            case "P2": return 2
            default: return 3
            }
        }
        collected.sort {
            (rank($0.item.tier), $0.kevRank, $0.confRank, $0.sevRank, -$0.epss, "\($0.item.file)|\($0.item.title)")
                < (rank($1.item.tier), $1.kevRank, $1.confRank, $1.sevRank, -$1.epss, "\($1.item.file)|\($1.item.title)")
        }
        var tierCounters: [String: Int] = [:]
        let indexed: [DrilldownFindingItem] = collected.map { entry in
            let nextIdx = (tierCounters[entry.item.tier] ?? 0) + 1
            tierCounters[entry.item.tier] = nextIdx
            return DrilldownFindingItem(
                id: entry.item.id,
                diagramId: entry.item.diagramId,
                repoName: entry.item.repoName,
                tier: entry.item.tier,
                title: entry.item.title,
                file: entry.item.file,
                reason: entry.item.reason,
                fingerprint: entry.item.fingerprint,
                indexCode: String(format: "%@-%02d", entry.item.tier, nextIdx),
                description: entry.item.description,
                fixCommand: entry.item.fixCommand,
                detectedAt: entry.item.detectedAt,
                isNew: entry.item.isNew,
                originalPriority: entry.item.originalPriority,
                verificationStatus: entry.item.verificationStatus,
                verificationEvidence: entry.item.verificationEvidence,
                nextVerificationStep: entry.item.nextVerificationStep,
                reachabilityStatus: entry.item.reachabilityStatus
            )
        }
        await MainActor.run {
            repoAuditItems = indexed
            if switchingRepo {
                let initialGroups = groupedDrilldownItems(indexed)
                expandedRepoAuditGroups = Set(initialGroups.prefix(3).map(\.id))
            }
        }
    }

    private func rescanSingleRepository(_ repo: WorkspaceRepository) async {
        guard !repoAuditRescanning, backend.isReady,
              let url = URL(string: "http://127.0.0.1:\(backend.port)/api/analyze") else { return }
        await MainActor.run { repoAuditRescanning = true }
        defer { Task { @MainActor in repoAuditRescanning = false } }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let payload: [String: Any] = ["repo": repo.name, "force": true]
        req.httpBody = try? JSONSerialization.data(withJSONObject: payload)
        _ = try? await URLSession.shared.data(for: req)
        await refreshAspmPortfolio()
        await refreshRemediationRequests()
        await loadNativeRepoAudit(diagramId: repo.id, force: true)
    }

    private func repositoryRow(_ repo: WorkspaceRepository, showCoverage: Bool = false) -> some View {
        let aspm = aspmRepos.first(where: { $0.id == repo.id || $0.repo == repo.name })
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 12) {
                Button {
                    repoAuditReturnToDashboard = false
                    selection = ["repo:" + repo.id]
                    coordinator.page = .audit
                } label: {
                    HStack(spacing: 12) {
                        if let aspm {
                            let gateTint: Color = {
                                switch aspm.releaseGate {
                                case "BLOCK": return SemanticColors.tierColor("P0")
                                case "WARN": return SemanticColors.tierColor("P1")
                                case "PASS": return SemanticColors.role("successText")
                                default: return .secondary
                                }
                            }()
                            Text(aspm.releaseGate)
                                .uiFont(.caption2.monospaced().bold())
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .frame(minWidth: 50)
                                .background(gateTint.opacity(0.16), in: Capsule())
                                .foregroundStyle(gateTint)
                        } else {
                            Image(systemName: "folder").uiFont(.title3).foregroundStyle(.secondary)
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            Text(repo.name).uiFont(.body.weight(.medium)).lineLimit(1)
                            HStack(spacing: 6) {
                                Text(repo.commit.isEmpty ? (english ? "Commit not recorded" : "コミット未記録") : String(repo.commit.prefix(10)))
                                Text("·")
                                if let analyzedLabel = formattedAnalysisDate(repo.analyzedAt) {
                                    Text(english ? "Analyzed: \(analyzedLabel)" : "解析日時: \(analyzedLabel)")
                                } else if let ghUpdated = formattedAnalysisDate(repo.updatedAt) {
                                    Text(english ? "Analysis date not recorded (GitHub updated: \(ghUpdated))" : "解析日時未記録 (GitHub更新: \(ghUpdated))")
                                } else {
                                    Text(english ? "Analysis date not recorded" : "解析日時未記録")
                                }
                            }
                            .uiFont(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 10)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if let aspm, (aspm.p0 + aspm.p1 + aspm.p2 + aspm.p3) > 0 {
                    HStack(spacing: 6) {
                        if aspm.p0 > 0 {
                            savedAnalysisTierPill(label: "P0", count: aspm.p0, color: SemanticColors.tierColor("P0")) {
                                openDrilldown(tier: "P0", diagramId: repo.id, title: "\(repo.name) — P0")
                            }
                        }
                        if aspm.p1 > 0 {
                            savedAnalysisTierPill(label: "P1", count: aspm.p1, color: SemanticColors.tierColor("P1")) {
                                openDrilldown(tier: "P1", diagramId: repo.id, title: "\(repo.name) — P1")
                            }
                        }
                        if aspm.p2 > 0 {
                            savedAnalysisTierPill(label: "P2", count: aspm.p2, color: SemanticColors.tierColor("P2")) {
                                openDrilldown(tier: "P2", diagramId: repo.id, title: "\(repo.name) — P2")
                            }
                        }
                        if aspm.p3 > 0 {
                            savedAnalysisTierPill(label: "P3", count: aspm.p3, color: SemanticColors.tierColor("P3")) {
                                openDrilldown(tier: "P3", diagramId: repo.id, title: "\(repo.name) — P3")
                            }
                        }
                    }
                } else {
                    Label(english ? "\(repo.findings) findings" : "指摘 \(repo.findings)件",
                          systemImage: SemanticColors.severitySymbol(repo.severity))
                        .uiFont(.callout).foregroundStyle(SemanticColors.severityColor(repo.severity))
                }

                Button {
                    repoAuditReturnToDashboard = false
                    selection = ["repo:" + repo.id]
                    coordinator.page = .audit
                } label: {
                    Image(systemName: "chevron.right").uiFont(.caption).foregroundStyle(.tertiary)
                }
                .buttonStyle(.plain)
            }

            if showCoverage, let aspm, !aspm.coverageCompact.isEmpty {
                HStack(spacing: 8) {
                    Text(english ? "Coverage:" : "監査カバレッジ:")
                        .uiFont(.caption2)
                        .foregroundStyle(.tertiary)
                    Text(aspm.coverageCompact)
                        .uiFont(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer()
                }
                .padding(.leading, 62)
            }
        }
        .padding(14)
        .help(english ? "Open saved audit for \(repo.name)" : "\(repo.name) の監査結果を開く")
        .contextMenu {
            repositoryContextMenu(for: repo)
        }
    }

    private func savedAnalysisTierPill(label: String, count: Int, color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text("\(label): \(count)")
                .uiFont(.caption2.bold().monospacedDigit())
                .foregroundStyle(color)
                .padding(.horizontal, 7)
                .padding(.vertical, 3)
                .background(color.opacity(0.16), in: Capsule())
        }
        .buttonStyle(.plain)
        .help(english ? "View \(label) findings (\(count))" : "\(label) の指摘を表示 (\(count)件)")
    }

    private var selectedRepositories: [WorkspaceRepository] {
        let selectedIDs = Set(selection.filter { $0.hasPrefix("repo:") }.map { String($0.dropFirst(5)) })
        return repositories.filter { selectedIDs.contains($0.id) }
    }

    private func targetRepositories(for clicked: WorkspaceRepository) -> [WorkspaceRepository] {
        let selected = selectedRepositories
        if selected.count > 1 && selected.contains(where: { $0.id == clicked.id }) {
            return selected
        }
        return [clicked]
    }

    @ViewBuilder
    private func repositoryContextMenu(for repo: WorkspaceRepository) -> some View {
        let targets = targetRepositories(for: repo)
        let updatable = targets.filter { !$0.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

        if targets.count == 1 {
            Button {
                selection = ["repo:" + repo.id]
                coordinator.page = .chat
                coordinator.send("copilot-chat", value: repo.id)
            } label: {
                Label(english ? "Ask AI / Copilot" : "AI / Copilot に相談", systemImage: "bubble.left.and.bubble.right")
            }
        }

        Button {
            Task { await runRepositoryBatch(updatable, endpoint: "/api/analyze") }
        } label: {
            Label(
                targets.count > 1
                    ? (english ? "Re-scan \(targets.count) Selected Repositories" : "選択した \(targets.count) 件を再スキャン")
                    : (english ? "Re-scan Repository" : "再スキャン"),
                systemImage: "arrow.trianglehead.2.clockwise.rotate.90"
            )
        }
        .disabled(updatable.isEmpty || !busyRepoIDs.isEmpty)

        Button {
            Task { await runRepositoryBatch(updatable, endpoint: "/api/sync") }
        } label: {
            Label(
                targets.count > 1
                    ? (english ? "Update \(targets.count) Selected Repositories" : "選択した \(targets.count) 件を更新")
                    : (english ? "Update Repository" : "リポジトリを更新"),
                systemImage: "arrow.clockwise"
            )
        }
        .disabled(updatable.isEmpty || !busyRepoIDs.isEmpty)

        if targets.count == 1,
           let url = URL(string: repo.url.trimmingCharacters(in: .whitespacesAndNewlines)),
           url.scheme == "https" {
            Button {
                NSWorkspace.shared.open(url)
            } label: {
                Label(english ? "Open on GitHub" : "GitHub で開く", systemImage: "safari")
            }
        }

        Divider()

        Button(role: .destructive) {
            reposPendingDeletion = targets
        } label: {
            Label(
                targets.count > 1
                    ? (english ? "Remove \(targets.count) Selected from RepoAUDT" : "選択した \(targets.count) 件を RepoAUDT から削除")
                    : (english ? "Remove from RepoAUDT" : "RepoAUDT から削除"),
                systemImage: "trash"
            )
        }
        .disabled(!busyRepoIDs.isEmpty)
    }

    private func runRepositoryBatch(_ targets: [WorkspaceRepository], endpoint: String) async {
        let validTargets = targets.filter { !$0.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        guard !validTargets.isEmpty, busyRepoIDs.isEmpty else { return }
        busyRepoIDs = Set(validTargets.map(\.id))
        defer { busyRepoIDs = [] }
        do {
            for target in validTargets {
                let targetURL = target.url.trimmingCharacters(in: .whitespacesAndNewlines)
                try await postRepositoryAction(endpoint, body: ["url": targetURL])
            }
            coordinator.send("refresh")
        } catch {
            repoActionError = error.localizedDescription
        }
    }

    private func deleteRepositories(_ targets: [WorkspaceRepository]) async {
        guard !targets.isEmpty, busyRepoIDs.isEmpty else { return }
        let targetIDs = targets.map(\.id)
        busyRepoIDs = Set(targetIDs)
        defer { busyRepoIDs = [] }
        do {
            if targetIDs.count == 1, let singleID = targetIDs.first {
                try await postRepositoryAction("/api/delete", body: ["id": singleID])
            } else {
                try await postRepositoryAction("/api/delete", body: ["ids": targetIDs])
            }
            let deletedTags = Set(targetIDs.map { "repo:" + $0 })
            selection.subtract(deletedTags)
            if selection.isEmpty {
                selection = [WorkspacePage.dashboard.rawValue]
                coordinator.page = .dashboard
            }
            coordinator.send("refresh")
        } catch {
            repoActionError = error.localizedDescription
        }
    }

    private func refreshGithubHealthStatus() async {
        guard backend.isReady, !checkingGithubHealth else { return }
        checkingGithubHealth = true
        defer { checkingGithubHealth = false }
        do {
            let json = try await requestJSON("/api/health")
            let services = json["services"] as? [[String: Any]] ?? []
            let apiSvc = services.first { ($0["id"] as? String) == "github_api" }
            let cliSvc = services.first { ($0["id"] as? String) == "gh_cli" }

            let apiStatus = (apiSvc?["status"] as? String ?? "ONLINE").uppercased()
            let apiDetails = apiSvc?["details"] as? String ?? ""
            let cliStatus = (cliSvc?["status"] as? String ?? "ONLINE").uppercased()
            let credStatus = cliSvc?["credential_status"] as? String ?? ""

            if apiStatus != "ONLINE" {
                githubConnectionIssue = english
                    ? "Cannot connect to GitHub (\(apiStatus))"
                    : "GitHub に接続できません（\(apiStatus)）"
                githubConnectionGuide = english
                    ? "Check your internet connection, VPN, or proxy settings. Detail: \(apiDetails)"
                    : "インターネット接続・VPN・プロキシ設定を確認してください。また、ターミナルで `gh auth login` を実行するか「AI 接続」画面で GitHub トークンを設定できます。（詳細: \(apiDetails)）"
            } else if cliStatus != "ONLINE" {
                githubConnectionIssue = english
                    ? "GitHub CLI (gh) is not connected"
                    : "GitHub CLI (gh) が GitHub に接続できていません"
                if credStatus == "not_installed" {
                    githubConnectionGuide = english
                        ? "Install GitHub CLI and sign in via Terminal: `brew install gh && gh auth login`, or configure a GitHub Token in AI Connections."
                        : "ターミナルで `brew install gh && gh auth login` を実行してサインインするか、「AI 接続」画面で GitHub トークンを設定してください。"
                } else {
                    githubConnectionGuide = english
                        ? "Run `gh auth login` in Terminal to connect your GitHub account, or set a GitHub Token in AI Connections."
                        : "ターミナルで `gh auth login` を実行して GitHub アカウントに接続するか、「AI 接続」画面で GitHub トークンを設定してください。"
                }
            } else {
                githubConnectionIssue = nil
                githubConnectionGuide = nil
            }
        } catch {
            // Keep silent if backend health is still warming up.
        }
    }

    private func refreshDashboardVersionHeader() async {
        guard backend.isReady else { return }
        do {
            let json = try await requestJSON("/api/app/update/check")
            if let commit = json["local_commit"] as? String, !commit.isEmpty {
                headerCommit = commit
            }
            let fmt = DateFormatter()
            fmt.dateFormat = "yyyy/MM/dd HH:mm"
            lastUpdateCheckLabel = fmt.string(from: Date())
        } catch {
            // Keep silent in background header check.
        }
    }

    @ViewBuilder
    private func commitMonitorBar() -> some View {
        GroupBox {
            HStack(spacing: 12) {
                Circle()
                    .fill(monitorEnabled ? SemanticColors.role("successText") : Color.secondary.opacity(0.5))
                    .frame(width: 8, height: 8)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        Text(english ? "Auto Commit Monitor" : "新着コミット監視")
                            .uiFont(.subheadline.weight(.semibold))
                        if monitorEnabled && monitorLaunchdInstalled {
                            Text(english ? "Background (launchd)" : "アプリ未起動時も監視 (launchd)")
                                .uiFont(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(SemanticColors.role("successText").opacity(0.14), in: Capsule())
                                .foregroundStyle(SemanticColors.role("successText"))
                        }
                        if !monitorLastCheckTime.isEmpty {
                            Text(
                                english
                                    ? "Last checked: \(monitorLastCheckTime)"
                                    : "最終確認: \(monitorLastCheckTime)"
                            )
                            .uiFont(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                        }
                    }
                    if monitorChecking && monitorCheckTotal > 0 {
                        let repoSuffix = monitorCheckRepo.isEmpty ? "" : " · \(monitorCheckRepo)"
                        Text(monitorProgressLabel + repoSuffix)
                        .uiFont(.caption.monospacedDigit())
                        .foregroundStyle(SemanticColors.role("infoText"))
                        .lineLimit(1)
                    } else if !monitorSummary.isEmpty {
                        Text(monitorSummary)
                            .uiFont(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    } else {
                        Text(
                            english
                                ? "Checks GitHub HEAD commits periodically and re-audits only updated repositories."
                                : "定期的に GitHub の HEAD コミットを確認し、更新があったリポジトリだけ自動再監査します。"
                        )
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    }
                    let latestCommitCandidate: (repo: String, time: String)? = {
                        var candidates: [(repo: String, time: String)] = []
                        for r in repositories {
                            if let t = formattedAnalysisDate(r.updatedAt), !t.isEmpty {
                                candidates.append((r.name, t))
                            }
                        }
                        for u in monitorUpdates {
                            if let t = formattedAnalysisDate(u.committedAt), !t.isEmpty {
                                candidates.append((u.repo, t))
                            }
                        }
                        return candidates.max(by: { $0.time < $1.time })
                    }()
                    if let latest = latestCommitCandidate {
                        HStack(spacing: 6) {
                            Image(systemName: "clock.arrow.circlepath")
                                .uiFont(.caption2)
                                .foregroundStyle(.tertiary)
                            Text(
                                english
                                    ? "Latest commit: \(latest.repo) (\(latest.time))"
                                    : "最終コミット: \(latest.repo) (\(latest.time))"
                            )
                            .uiFont(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        }
                    }
                }
                Spacer(minLength: 0)
                Picker("", selection: Binding(
                    get: { monitorIntervalSec },
                    set: { newInterval in
                        monitorIntervalSec = newInterval
                        Task { await updateMonitorConfig(enabled: monitorEnabled, intervalSec: newInterval) }
                    }
                )) {
                    Text(english ? "5m" : "5分").tag(300)
                    Text(english ? "15m" : "15分").tag(900)
                    Text(english ? "30m" : "30分").tag(1800)
                    Text(english ? "1h" : "1時間").tag(3600)
                    Text(english ? "3h" : "3時間").tag(10800)
                    Text(english ? "6h" : "6時間").tag(21600)
                    Text(english ? "24h" : "24時間").tag(86400)
                }
                .labelsHidden()
                .frame(width: 96)
                .disabled(!backend.isReady)

                Toggle("", isOn: Binding(
                    get: { monitorEnabled },
                    set: { newEnabled in
                        monitorEnabled = newEnabled
                        Task { await updateMonitorConfig(enabled: newEnabled, intervalSec: monitorIntervalSec) }
                    }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(!backend.isReady)

                Button {
                    Task { await triggerMonitorCheckNow() }
                } label: {
                    if monitorChecking {
                        HStack(spacing: 5) {
                            ProgressView().controlSize(.small)
                            if monitorCheckTotal > 0 {
                                Text(monitorProgressLabel)
                                    .monospacedDigit()
                            } else {
                                Text(english ? "Checking…" : "確認中…")
                            }
                        }
                    } else {
                        Label(english ? "Check now" : "今すぐ確認", systemImage: "arrow.triangle.2.circlepath")
                            .foregroundStyle(.primary)
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(monitorChecking || !backend.isReady)

                Button {
                    showNotificationSettingsSheet = true
                    Task { await loadNotificationSettings() }
                } label: {
                    Label(english ? "Alerts" : "通知設定", systemImage: "bell.badge")
                        .foregroundStyle(.primary)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(!backend.isReady)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
    }

    @ViewBuilder
    private func notificationSettingsSheet() -> some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Label(english ? "Notification Settings" : "通知設定（macOS / Google Chat）", systemImage: "bell.badge.fill")
                    .uiFont(.headline)
                Spacer()
                Button(english ? "Close" : "閉じる") {
                    showNotificationSettingsSheet = false
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 12) {
                    Text(english ? "Channels" : "通知先チャネル")
                        .uiFont(.subheadline.weight(.semibold))

                    HStack {
                        Toggle(english ? "macOS Desktop Notifications" : "macOS デスクトップ通知（アプリ未起動時も有効）", isOn: $notifMacosEnabled)
                            .toggleStyle(.switch)
                        Spacer()
                        Button {
                            Task { await sendTestNotification(channel: "macos") }
                        } label: {
                            if notifTestingChannel == "macos" {
                                ProgressView().controlSize(.small)
                            } else {
                                Text(english ? "Test" : "テスト送信")
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(notifTestingChannel != nil)
                    }

                    Divider()

                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Google Chat Incoming Webhook URL")
                                .uiFont(.subheadline.weight(.medium))
                            if notifGoogleChatConfigured {
                                Text(english ? "Configured" : "設定済み")
                                    .uiFont(.caption2.weight(.semibold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(SemanticColors.role("successText").opacity(0.16), in: Capsule())
                                    .foregroundStyle(SemanticColors.role("successText"))
                            }
                            Spacer()
                            if notifGoogleChatConfigured {
                                Button(english ? "Clear" : "解除") {
                                    Task { await saveNotificationSettings(clearWebhook: true) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            Button {
                                Task { await sendTestNotification(channel: "google_chat") }
                            } label: {
                                if notifTestingChannel == "google_chat" {
                                    ProgressView().controlSize(.small)
                                } else {
                                    Text(english ? "Test Chat" : "テスト送信")
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(notifTestingChannel != nil || (!notifGoogleChatConfigured && notifGoogleChatWebhookInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty))
                        }
                        TextField(
                            notifGoogleChatConfigured && !notifGoogleChatMasked.isEmpty
                                ? notifGoogleChatMasked
                                : "https://chat.googleapis.com/v1/spaces/.../messages?key=...&token=...",
                            text: $notifGoogleChatWebhookInput
                        )
                        .textFieldStyle(.roundedBorder)
                        .uiFont(.caption.monospaced())
                        Text(
                            english
                                ? "Create an Incoming Webhook in your Google Chat space (Space settings → Apps & integrations → Webhooks) and paste the URL here."
                                : "Google Chat のスペース設定 →「アプリと統合」→「Webhook」から発行した URL を貼り付けてください。"
                        )
                        .uiFont(.caption2)
                        .foregroundStyle(.secondary)
                    }
                }
                .padding(10)
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 10) {
                    Text(english ? "Notify me when..." : "通知するタイミング（複数選択可）")
                        .uiFont(.subheadline.weight(.semibold))

                    Toggle(isOn: $notifEventNewP0) {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(english ? "New P0 Critical finding detected" : "🚨 新規 P0（緊急：シークレット漏洩・マルウェア等）が検出されたとき")
                                .uiFont(.subheadline)
                        }
                    }
                    Toggle(isOn: $notifEventNewP1) {
                        Text(english ? "New P1 High-priority finding detected" : "⚠️ 新規 P1（最優先：KEV / RCE / 認証バイパス等）が検出されたとき")
                            .uiFont(.subheadline)
                    }
                    Toggle(isOn: $notifEventResolved) {
                        Text(english ? "Previous findings not detected on re-audit" : "再監査で指摘が再検出されなかったとき")
                            .uiFont(.subheadline)
                    }
                    Toggle(isOn: $notifEventNewCommit) {
                        Text(english ? "Any new commit is detected & re-audited" : "🔄 新着コミットを検知して再監査したとき（すべて）")
                            .uiFont(.subheadline)
                    }
                }
                .padding(10)
            }

            if !notifStatusMessage.isEmpty {
                Text(notifStatusMessage)
                    .uiFont(.caption)
                    .foregroundStyle(notifStatusIsError ? SemanticColors.role("dangerText") : SemanticColors.role("successText"))
            }

            HStack {
                Spacer()
                Button {
                    Task { await saveNotificationSettings(clearWebhook: false) }
                } label: {
                    if notifSaving {
                        ProgressView().controlSize(.small)
                    } else {
                        Label(english ? "Save Settings" : "設定を保存", systemImage: "checkmark.circle.fill")
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(notifSaving)
            }
        }
        .padding(20)
        .frame(width: 560)
    }

    private func loadNotificationSettings() async {
        guard backend.isReady, let url = URL(string: "http://127.0.0.1:\(backend.port)/api/settings") else { return }
        do {
            let (data, _) = try await URLSession.shared.data(from: url)
            guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let notif = json["notifications"] as? [String: Any] else { return }
            let events = notif["events"] as? [String: Any] ?? [:]
            await MainActor.run {
                notifMacosEnabled = (notif["macos_enabled"] as? Bool) ?? true
                notifGoogleChatConfigured = (notif["google_chat_configured"] as? Bool) ?? false
                notifGoogleChatMasked = (notif["google_chat_webhook_masked"] as? String) ?? ""
                notifGoogleChatWebhookInput = ""
                notifEventNewP0 = (events["new_p0"] as? Bool) ?? true
                notifEventNewP1 = (events["new_p1"] as? Bool) ?? true
                notifEventResolved = (events["resolved_findings"] as? Bool) ?? true
                notifEventNewCommit = (events["new_commit"] as? Bool) ?? true
                notifStatusMessage = ""
            }
        } catch {
            // non-fatal
        }
    }

    private func saveNotificationSettings(clearWebhook: Bool) async {
        guard backend.isReady, let url = URL(string: "http://127.0.0.1:\(backend.port)/api/settings") else { return }
        await MainActor.run {
            notifSaving = true
            notifStatusMessage = ""
        }
        defer { Task { @MainActor in notifSaving = false } }
        var notifPayload: [String: Any] = [
            "macos_enabled": notifMacosEnabled,
            "events": [
                "new_p0": notifEventNewP0,
                "new_p1": notifEventNewP1,
                "resolved_findings": notifEventResolved,
                "new_commit": notifEventNewCommit,
            ],
        ]
        if clearWebhook {
            notifPayload["clear_google_chat_webhook"] = true
        } else {
            let trimmed = notifGoogleChatWebhookInput.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                notifPayload["google_chat_webhook"] = trimmed
            }
        }
        do {
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: ["notifications": notifPayload])
            let (data, _) = try await URLSession.shared.data(for: req)
            if let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
               let notif = json["notifications"] as? [String: Any] {
                await MainActor.run {
                    notifGoogleChatConfigured = (notif["google_chat_configured"] as? Bool) ?? false
                    notifGoogleChatMasked = (notif["google_chat_webhook_masked"] as? String) ?? ""
                    notifGoogleChatWebhookInput = ""
                    notifStatusIsError = false
                    notifStatusMessage = english ? "Notification settings saved." : "通知設定を保存しました。"
                }
            }
        } catch {
            await MainActor.run {
                notifStatusIsError = true
                notifStatusMessage = english ? "Failed to save settings." : "設定の保存に失敗しました。"
            }
        }
    }

    private func sendTestNotification(channel: String) async {
        await MainActor.run {
            notifTestingChannel = channel
            notifStatusMessage = ""
        }
        defer { Task { @MainActor in notifTestingChannel = nil } }

        if channel == "macos" {
            let title = english ? "RepoAUDT Mac — Test Notification" : "RepoAUDT Mac — テスト通知"
            let body = english
                ? "macOS notifications are working (alerts will appear for new commits and P0/P1 findings)."
                : "macOS 通知は正常に動作しています（新着コミット・新規 P0/P1 検出時にお知らせします）。"
            let (ok, msg): (Bool, String) = await withCheckedContinuation { continuation in
                AppNotificationManager.sendNotification(title: title, body: body, identifierPrefix: "repoaudt-test") { ok, msg in
                    continuation.resume(returning: (ok, msg))
                }
            }
            await MainActor.run {
                notifStatusIsError = !ok
                notifStatusMessage = ok
                    ? (english ? "macOS notification sent." : "macOS 通知を送信しました")
                    : msg
            }
            return
        }

        guard backend.isReady, let url = URL(string: "http://127.0.0.1:\(backend.port)/api/notifications/test") else { return }
        var body: [String: Any] = ["channel": channel]
        if channel == "google_chat" {
            let trimmed = notifGoogleChatWebhookInput.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                body["google_chat_webhook"] = trimmed
            }
        }
        do {
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
            let (data, _) = try await URLSession.shared.data(for: req)
            if let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                let ok = (json["ok"] as? Bool) ?? false
                let msg = (json["message"] as? String) ?? (ok ? "送信しました" : "送信に失敗しました")
                await MainActor.run {
                    notifStatusIsError = !ok
                    notifStatusMessage = msg
                }
            }
        } catch {
            await MainActor.run {
                notifStatusIsError = true
                notifStatusMessage = english ? "Test notification failed." : "テスト通知の送信に失敗しました。"
            }
        }
    }

    private func localizedFindingTitle(_ raw: String) -> String {
        guard english else { return raw }
        var s = raw
        let exactReplacements: [(String, String)] = [
            ("[GitHub Actions監査]", "[GitHub Actions Audit]"),
            ("[シークレット漏洩検知]", "[Secret Leak]"),
            ("[シークレット設定ファイル漏洩]", "[Credential File Leak]"),
            ("[環境設定ファイルコミット]", "[Env Config Committed]"),
            ("[隠し文字/マルウェア検知]", "[Hidden Unicode / Malware]"),
            ("[隠し文字検知]", "[Hidden Unicode]"),
            ("[AIルールバックドア検知]", "[AI Rules Backdoor]"),
            ("[GEMINI_CLI AI監査]", "[Gemini CLI AI Audit]"),
            ("[GEMINI_CLI監査]", "[Gemini CLI Audit]"),
            ("[CLAUDE AI監査]", "[Claude AI Audit]"),
            ("[OPENAI AI監査]", "[OpenAI AI Audit]"),
            ("によるシェルインジェクションリスク", "shell injection risk"),
            ("が平文でハードコードされています", "is hardcoded in plaintext"),
            ("に認証情報が含まれたままコミットされています", "committed with embedded credentials"),
            ("Trojan Source BiDi 制御文字が検出されました", "Trojan Source BiDi override character detected"),
            ("不可視 Unicode Tags による隠し指示が検出されました", "Invisible Unicode Tags prompt smuggling detected"),
            ("非同期 fetch 通信のタイムアウト制御 (AbortSignal) 追加", "Add AbortSignal timeout control to async fetch"),
            ("の責務分離とテスト容易性向上", "module decomposition & testability improvement"),
            ("認証情報を含む設定ファイルのコミット", "Config file committed with credentials"),
            ("マルウェアパッケージ検出", "Malicious Package Detected"),
        ]
        for (ja, en) in exactReplacements {
            s = s.replacingOccurrences(of: ja, with: en)
        }
        if let regex = try? NSRegularExpression(pattern: "肥大化モジュール \\((\\d+)行\\)") {
            let range = NSRange(s.startIndex..., in: s)
            s = regex.stringByReplacingMatches(in: s, options: [], range: range, withTemplate: "Oversized module ($1 lines)")
        }
        return s
    }

    private func localizedPriorityReason(_ raw: String) -> String {
        guard english else { return raw }
        if raw.contains("OpenSSF Malicious Package") {
            return "OpenSSF Malicious Package (MAL-*) — immediate removal & compromise investigation required"
        }
        if raw.contains("隠し文字・AIルールバックドア検知") {
            return "Hidden Unicode / AI rules backdoor detected — inspect & remove immediately"
        }
        if raw.contains("YARA マルウェア検知") {
            return "YARA malware signature match — quarantine & investigate immediately"
        }
        if raw.contains("有効なシークレットキー") {
            return "Active verified secret key — immediate revocation required"
        }
        if raw.contains("失効済みキー") {
            return "Revoked secret key (history cleanup recommended)"
        }
        if raw.contains("汎用APIキー候補") {
            return "Generic API key candidate (non-provider format — manual verification recommended)"
        }
        if raw.contains("実シークレット漏洩") {
            return "Exposed plaintext secret / credential file — immediate revocation required"
        }
        if raw.contains("環境設定ファイルのGit管理") {
            return "Environment config file tracked in Git (no secret detected — .gitignore recommended)"
        }
        if raw.contains("JSON-LD 出力の") {
            return "JSON-LD script escape hardening recommended (.replace(/</g, '\\\\u003c'))"
        }
        if raw.contains("固定翻訳文等の dangerouslySetInnerHTML") {
            return "Static/i18n dangerouslySetInnerHTML (DOMPurify or plain JSX recommended)"
        }
        if raw.contains("XSS リスク") {
            return "XSS risk — sanitize dynamic HTML with DOMPurify before rendering"
        }
        if raw.contains("CISA KEV") {
            return "CISA KEV actively exploited vulnerability — immediate patching required"
        }
        if raw.contains("高EPSS") || raw.contains("EPSS") {
            return "High-EPSS / High-impact vulnerability — prioritize patching"
        }
        return raw
    }

    private func resolvedTier(for item: ResolvedFindingSummary, repo: String) -> String {
        let badge = remediationIndexBadge(repo: repo, file: item.file, title: item.title)
        if badge.hasPrefix("P0") { return "P0" }
        if badge.hasPrefix("P1") { return "P1" }
        if badge.hasPrefix("P2") { return "P2" }
        if badge.hasPrefix("P3") { return "P3" }
        if item.requiresRevoke { return "P0" }
        switch item.severity.lowercased() {
        case "critical", "high": return "P1"
        case "medium", "warning": return "P2"
        default: return "P3"
        }
    }

    private func resolvedTierSummaryPills(for updates: [MonitorUpdateEvent]) -> [(tier: String, count: Int, color: Color)] {
        var counts: [String: Int] = ["P0": 0, "P1": 0, "P2": 0, "P3": 0]
        for upd in updates {
            for item in upd.resolvedFindings {
                let t = resolvedTier(for: item, repo: upd.repo)
                counts[t, default: 0] += 1
            }
        }
        let defs: [(String, Color)] = [
            ("P0", SemanticColors.tierColor("P0")),
            ("P1", SemanticColors.tierColor("P1")),
            ("P2", SemanticColors.tierColor("P2")),
            ("P3", SemanticColors.tierColor("P3")),
        ]
        return defs.compactMap { tier, col in
            let c = counts[tier] ?? 0
            return c > 0 ? (tier: tier, count: c, color: col) : nil
        }
    }

    @ViewBuilder
    private func listPaginationControls(
        pageSize: Binding<Int>,
        pageIndex: Binding<Int>,
        totalPages: Int
    ) -> some View {
        let safeTotal = max(1, totalPages)
        let safePage = min(max(0, pageIndex.wrappedValue), safeTotal - 1)
        let allowedSizes = [1, 3, 5, 10, 50, 100]
        let clampedSelection = allowedSizes.contains(pageSize.wrappedValue) ? pageSize.wrappedValue : 100
        HStack(spacing: 8) {
            HStack(spacing: 5) {
                Text(english ? "Show:" : "表示件数:")
                    .uiFont(.caption2)
                    .foregroundStyle(.secondary)
                Picker("", selection: Binding(
                    get: { clampedSelection },
                    set: { newSize in
                        pageSize.wrappedValue = newSize
                        pageIndex.wrappedValue = 0
                    }
                )) {
                    ForEach(allowedSizes, id: \.self) { size in
                        Text("\(size)").tag(size)
                    }
                }
                .labelsHidden()
                .frame(width: 68)
            }
            HStack(spacing: 4) {
                Button {
                    pageIndex.wrappedValue = max(0, safePage - 1)
                } label: {
                    Image(systemName: "chevron.left")
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(safePage <= 0)

                Text("\(safePage + 1) / \(safeTotal)")
                    .uiFont(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .frame(minWidth: 40)

                Button {
                    pageIndex.wrappedValue = min(safeTotal - 1, safePage + 1)
                } label: {
                    Image(systemName: "chevron.right")
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(safePage >= safeTotal - 1)
            }
        }
    }

    @ViewBuilder
    private func monitorUpdatesCard() -> some View {
        let visibleEvents = monitorScope.rows(monitorUpdates)
        let totalCount = visibleEvents.count
        let pageSize = max(1, monitorPageSize)
        let totalPages = max(1, (totalCount + pageSize - 1) / pageSize)
        let safePage = min(max(0, monitorPageIndex), totalPages - 1)
        let startIdx = safePage * pageSize
        let endIdx = min(totalCount, startIdx + pageSize)
        let pageSlice = startIdx < endIdx ? Array(visibleEvents[startIdx..<endIdx]) : []
        let totalTierPills = resolvedTierSummaryPills(for: monitorScope == .commits ? [] : visibleEvents)

        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    Button {
                        withAnimation(.easeInOut(duration: 0.16)) {
                            monitorUpdatesCardCollapsed.toggle()
                        }
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: monitorUpdatesCardCollapsed ? "chevron.right" : "chevron.down")
                                .uiFont(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .frame(width: 12)
                            Label(
                                english ? "Commit and re-audit log" : "コミット・再監査履歴",
                                systemImage: "checkmark.seal.fill"
                            )
                            .uiFont(.subheadline.weight(.semibold))
                            .foregroundStyle(SemanticColors.role("successText"))
                            Text(english ? "(\(totalCount))" : "(\(totalCount)件)")
                                .uiFont(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                            ForEach(totalTierPills, id: \.tier) { pill in
                                Text(english ? "\(pill.tier): \(pill.count)" : "\(pill.tier): \(pill.count)件")
                                    .uiFont(.caption2.monospacedDigit().bold())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1)
                                    .background(pill.color.opacity(0.16), in: Capsule())
                                    .foregroundStyle(pill.color)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    Spacer()
                    if !monitorUpdatesCardCollapsed {
                        listPaginationControls(
                            pageSize: $monitorPageSize,
                            pageIndex: $monitorPageIndex,
                            totalPages: totalPages
                        )
                    }
                }

                if !monitorUpdatesCardCollapsed {
                    MonitorScopePicker(scope: $monitorScope, english: english)
                        .onChange(of: monitorScope) { _, _ in monitorPageIndex = 0 }
                    if visibleEvents.isEmpty { Text(english ? "No matching events" : "該当する履歴はありません") }
                    ForEach(pageSlice) { upd in
                        if monitorScope == .commits {
                            VStack(alignment: .leading) {
                                Text(upd.repo + " · " + upd.newCommit).uiFont(.callout.bold())
                                Text(eventTimes(upd, compact: true)).uiFont(.caption).foregroundStyle(.secondary)
                            }
                        } else {
                            monitorUpdateRow(upd)
                        }
                    }
                }
            }
            .padding(12)
        }
    }

    private func lastKnownHead(_ repo: WorkspaceRepository) -> String? {
        if let head = observedHeads[repo.id] { return head }
        // Older logs only have short hashes. Never infer a mismatch after a manual refresh.
        guard let event = monitorUpdates.first(where: { $0.repo == repo.name && $0.phase != "history" }),
              event.phase == "failed", event.oldCommit.count >= 7,
              repo.commit.hasPrefix(event.oldCommit) else { return nil }
        return event.newCommit
    }

    private func eventPhase(_ event: MonitorUpdateEvent) -> String {
        switch event.phase {
        case "detected": return english ? "Detected" : "新着コミット検出"
        case "queued": return english ? "Queued" : "再監査待ち"
        case "running": return english ? "Auditing" : "再監査中"
        case "failed":
            let stale = coordinator.repositories.contains { repo in
                guard repo.name == event.repo, let head = lastKnownHead(repo),
                      event.newCommit.count >= 7, head.hasPrefix(event.newCommit) else { return false }
                return MonitorEvidence.isStale(saved: repo.commit, head: head)
            }
            let label = stale ? (english ? "Audit failed · Latest unaudited" : "再監査失敗・最新コミット未監査")
                              : (english ? "Audit failed" : "再監査失敗")
            return label + " · " + MonitorEvidence.failure(event.failure, english: english)
        case "interrupted": return english ? "Interrupted" : "中断"
        case "history": return english ? "Not individually audited" : "個別監査なし"
        case "superseded": return english ? "Revision changed" : "対象更新・未確認"
        default:
            let base = event.phase == "legacy" ? (english ? "Recorded" : "記録済み") : (english ? "Completed" : "監査完了")
            return event.newCount > 0 ? base + (english ? " · \(event.newCount) new" : "・新規指摘\(event.newCount)件") : base
        }
    }

    private func eventColor(_ event: MonitorUpdateEvent) -> Color {
        switch event.phase {
        case "detected": return .blue
        case "queued": return .yellow
        case "running", "interrupted", "superseded": return .orange
        case "failed": return .red
        case "history": return .secondary
        default: return event.newCount > 0 ? .red : event.resolvedCount > 0 ? .orange : .secondary
        }
    }

    private func eventTimes(_ event: MonitorUpdateEvent, compact: Bool) -> String {
        func stamp(_ value: String) -> String { formattedAnalysisDate(value) ?? value }
        if monitorScope == .commits {
            return event.committedAt.isEmpty ? (english ? "Commit time unknown" : "コミット日時不明")
                : (english ? "Commit " : "コミット ") + stamp(event.committedAt)
        }
        if compact && monitorScope == .audits {
            if !event.failedAt.isEmpty { return (english ? "Failed " : "失敗 ") + stamp(event.failedAt) }
            if !event.completedAt.isEmpty { return (english ? "Completed " : "完了 ") + stamp(event.completedAt) }
            return (english ? "Recorded " : "記録 ") + stamp(event.detectedAt)
        }
        if event.phase == "legacy" { return (english ? "Recorded " : "記録 ") + stamp(event.detectedAt) }
        var parts: [String] = []
        if !event.committedAt.isEmpty { parts.append((english ? "Commit " : "コミット ") + stamp(event.committedAt)) }
        if !compact || parts.isEmpty { parts.append((english ? "Detected " : "検出 ") + stamp(event.detectedAt)) }
        if !compact && !event.completedAt.isEmpty { parts.append((english ? "Completed " : "監査完了 ") + stamp(event.completedAt)) }
        if !compact && !event.failedAt.isEmpty { parts.append((english ? "Failed " : "失敗 ") + stamp(event.failedAt)) }
        if event.partial { parts.append(english ? "Partial history" : "履歴一部未取得") }
        return parts.joined(separator: "  ·  ")
    }

    @ViewBuilder
    private func monitorUpdateRow(_ upd: MonitorUpdateEvent) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(upd.repo)
                    .uiFont(.subheadline.weight(.semibold))
                if !upd.oldCommit.isEmpty || !upd.newCommit.isEmpty {
                    Text(upd.oldCommit.isEmpty ? upd.newCommit : "\(upd.oldCommit) → \(upd.newCommit)")
                        .uiFont(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                Text(eventPhase(upd)).foregroundStyle(eventColor(upd)).uiFont(.caption.bold())
                Spacer()
                if upd.resolvedCount > 0 {
                    let rowTierPills = resolvedTierSummaryPills(for: [upd])
                    HStack(spacing: 5) {
                        ForEach(rowTierPills, id: \.tier) { pill in
                            Text(english ? "\(pill.tier): \(pill.count)" : "\(pill.tier): \(pill.count)件")
                                .uiFont(.caption2.monospacedDigit().bold())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(pill.color.opacity(0.16), in: Capsule())
                                .foregroundStyle(pill.color)
                        }
                        Text((upd.blocked ? (english ? "Unverifiable " : "検証不能 ") : (english ? "Review " : "再検出なし・要確認 ")) + String(upd.resolvedCount))
                            .uiFont(.caption.weight(.semibold))
                            .foregroundStyle(.orange)
                    }
                } else if ["legacy", "completed"].contains(upd.phase) {
                    Text(english ? "Remaining: \(upd.findings)" : "残存指摘: \(upd.findings)件")
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Text(eventTimes(upd, compact: false)).uiFont(.caption.monospacedDigit()).foregroundStyle(.secondary)
            if !["legacy", "completed"].contains(upd.phase) {
                EmptyView()
            } else if upd.resolvedFindings.isEmpty {
                Text(
                    english
                        ? "No findings resolved since the prior audit."
                        : "前回監査から再検出されなかった指摘はありません（現在の指摘: \(upd.findings)件）。"
                )
                .uiFont(.caption)
                .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(Array(upd.resolvedFindings.prefix(8))) { item in
                        resolvedFindingRow(item, repo: upd.repo)
                    }
                    if upd.resolvedCount > 8 {
                        Text(english ? "…and \(upd.resolvedCount - 8) more not detected" : "…ほか \(upd.resolvedCount - 8) 件再検出なし")
                            .uiFont(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.leading, 6)
            }
        }
        .padding(10)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.4)))
    }

    private func remediationIndexBadge(repo: String, file: String, title: String) -> String {
        let cleanFile = file.components(separatedBy: " (Target:").first?.trimmingCharacters(in: .whitespacesAndNewlines) ?? file
        if let rec = remediationRequests.values.first(where: {
            $0.repo == repo && ($0.file == cleanFile || (!title.isEmpty && $0.title == title))
        }) {
            return rec.indexCode.isEmpty ? rec.tier : rec.indexCode
        }
        return ""
    }

    @ViewBuilder
    private func resolvedFindingRow(_ item: ResolvedFindingSummary, repo: String = "") -> some View {
        let tier = resolvedTier(for: item, repo: repo)
        let tierTint = SemanticColors.tierColor(tier)
        let idxBadge = remediationIndexBadge(repo: repo, file: item.file, title: item.title)
        HStack(spacing: 6) {
            if !idxBadge.isEmpty {
                let badgeTint = SemanticColors.tierColor(String(idxBadge.prefix(2)))
                Text(idxBadge)
                    .uiFont(.caption2.monospaced().bold())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(badgeTint.opacity(0.18), in: Capsule())
                    .foregroundStyle(badgeTint)
            } else {
                Text(tier)
                    .uiFont(.caption2.monospaced().weight(.bold))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(tierTint.opacity(0.16), in: Capsule())
                    .foregroundStyle(tierTint)
            }
            Text(localizedFindingTitle(item.title))
                .uiFont(.caption)
                .lineLimit(1)
            if !item.file.isEmpty {
                Text("(\(item.file))")
                    .uiFont(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            if item.requiresRevoke {
                Text(english ? "Verify Revoked" : "要Revoke確認")
                    .uiFont(.caption2.weight(.semibold))
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .background(SemanticColors.role("warningText").opacity(0.18), in: Capsule())
                    .foregroundStyle(SemanticColors.role("warningText"))
            }
        }
    }

    @ViewBuilder
    private func revocationChecklistCard() -> some View {
        let pendingCount = revocationChecks.filter { !$0.revokedConfirmed }.count
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                Button {
                    withAnimation(.easeInOut(duration: 0.16)) {
                        revocationCardCollapsed.toggle()
                    }
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: revocationCardCollapsed ? "chevron.right" : "chevron.down")
                            .uiFont(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .frame(width: 12)
                        Image(systemName: pendingCount > 0 ? "key.fill" : "checkmark.shield.fill")
                            .foregroundStyle(pendingCount > 0 ? SemanticColors.role("warningText") : SemanticColors.role("successText"))
                        Text(
                            english
                                ? "Git History & Provider Key Revocation Checklist"
                                : "Git 履歴残存・キー失効（Revoke / Rotate）確認"
                        )
                        .uiFont(.subheadline.weight(.semibold))
                        Spacer()
                        Text(
                            pendingCount > 0
                                ? (english ? "\(pendingCount) pending" : "未確認 \(pendingCount)件")
                                : (english ? "All verified" : "すべて確認済み")
                        )
                        .uiFont(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(
                            (pendingCount > 0 ? SemanticColors.role("warningText") : SemanticColors.role("successText")).opacity(0.16),
                            in: Capsule()
                        )
                        .foregroundStyle(pendingCount > 0 ? SemanticColors.role("warningText") : SemanticColors.role("successText"))
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if !revocationCardCollapsed {
                    HStack(spacing: 8) {
                        Text(
                            english
                                ? "Even after removal from HEAD, keys remain in Git commit history. Confirm that each key has been revoked/rotated in AWS IAM, OpenAI, or RDS."
                                : "HEAD から削除されても過去コミット履歴にはキーが残るため、AWS IAM / OpenAI / RDS 等での無効化・変更が完了したらチェックを入れてください。"
                        )
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                        Spacer(minLength: 8)
                        let batchTargets = pendingCount > 0 ? revocationChecks.filter { !$0.revokedConfirmed } : revocationChecks
                        Button {
                            copyRevocationRequestText(items: batchTargets, feedbackKey: "__batch__")
                        } label: {
                            Label(
                                copiedRevocationKey == "__batch__"
                                    ? (english ? "Copied!" : "コピー済")
                                    : (english ? "Copy Batch Request (\(batchTargets.count))" : "一括修正依頼をコピー (\(batchTargets.count))"),
                                systemImage: copiedRevocationKey == "__batch__" ? "checkmark" : "doc.on.doc"
                            )
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }

                    ForEach(revocationChecks.prefix(10)) { rev in
                        revocationRow(rev)
                    }
                }
            }
            .padding(12)
        }
    }

    @ViewBuilder
    private func revocationRow(_ rev: SecretRevocationItem) -> some View {
        HStack(spacing: 10) {
            Button {
                Task { await toggleRevocationConfirmation(key: rev.id, confirmed: !rev.revokedConfirmed) }
            } label: {
                Image(systemName: rev.revokedConfirmed ? "checkmark.square.fill" : "square")
                    .uiFont(.title3)
                    .foregroundStyle(rev.revokedConfirmed ? SemanticColors.role("successText") : .secondary)
            }
            .buttonStyle(.plain)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    let revBadge = remediationIndexBadge(repo: rev.repo, file: rev.file, title: rev.title)
                    if !revBadge.isEmpty {
                        Text(revBadge)
                            .uiFont(.caption2.monospaced().bold())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Color(red: 0.92, green: 0.24, blue: 0.28).opacity(0.18), in: Capsule())
                            .foregroundStyle(Color(red: 0.92, green: 0.24, blue: 0.28))
                    }
                    Text(rev.repo)
                        .uiFont(.caption.weight(.semibold))
                    if !rev.newCommit.isEmpty {
                        Text("HEAD: \(rev.newCommit)")
                            .uiFont(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    if !rev.file.isEmpty {
                        Text(rev.file)
                            .uiFont(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    if rev.historyStatus == "purged_from_history" {
                        Text(english ? "✓ Purged from Git history" : "✓ 履歴からも完全削除済")
                            .uiFont(.caption2.bold())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(SemanticColors.role("successText").opacity(0.16), in: Capsule())
                            .foregroundStyle(SemanticColors.role("successText"))
                    } else if rev.historyStatus == "head_removed_in_history" {
                        Text(english ? "Removed from HEAD · In Git history (\(rev.historyCommitCount))" : "HEAD削除済・履歴に残存 (\(rev.historyCommitCount)コミット)")
                            .uiFont(.caption2.bold())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(SemanticColors.role("warningText").opacity(0.16), in: Capsule())
                            .foregroundStyle(SemanticColors.role("warningText"))
                    } else if rev.historyStatus == "still_in_head" {
                        Text(english ? "Still in HEAD" : "HEAD に残存")
                            .uiFont(.caption2.bold())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(SemanticColors.role("dangerText").opacity(0.16), in: Capsule())
                            .foregroundStyle(SemanticColors.role("dangerText"))
                    }
                }
                Text(rev.title)
                    .uiFont(.caption)
                    .strikethrough(rev.revokedConfirmed, color: .secondary)
                    .foregroundStyle(rev.revokedConfirmed ? .secondary : .primary)
                    .lineLimit(1)
                if !rev.liveCheckMessage.isEmpty {
                    let msgColor: Color = {
                        switch rev.liveCheckStatus {
                        case "revoked", "purged": return SemanticColors.role("successText")
                        case "active": return SemanticColors.role("dangerText")
                        default: return .secondary
                        }
                    }()
                    Text(rev.liveCheckMessage)
                        .uiFont(.caption2.weight(rev.liveCheckStatus == "active" ? .bold : .medium))
                        .foregroundStyle(msgColor)
                        .lineLimit(2)
                }
            }
            Spacer(minLength: 0)
            HStack(spacing: 8) {
                Button {
                    copyRevocationRequestText(items: [rev], feedbackKey: rev.id)
                } label: {
                    Label(
                        copiedRevocationKey == rev.id
                            ? (english ? "Copied" : "コピー済")
                            : (english ? "Copy Request" : "依頼コピー"),
                        systemImage: copiedRevocationKey == rev.id ? "checkmark" : "doc.on.doc"
                    )
                    .foregroundStyle(.primary)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help(english ? "Copy key revocation & Git history remediation request" : "この項目のキー失効・履歴削除依頼をコピーします")

                Button {
                    Task { await runLiveRevocationCheck(key: rev.id) }
                } label: {
                    if checkingRevocationKey == rev.id {
                        ProgressView().controlSize(.small)
                    } else {
                        Label(english ? "Check Live" : "失効チェック", systemImage: "antenna.radiowaves.left.and.right")
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(checkingRevocationKey != nil)
                .help(english ? "Explicitly verify via read-only AWS/OpenAI/GitHub API whether this key is revoked" : "明示操作時のみ AWS / OpenAI / GitHub の読み取り専用 API でキーが本当に無効化済みか確認します")

                if rev.revokedConfirmed {
                    Text(english ? "Revoked ✓" : "Revoke済み ✓")
                        .uiFont(.caption.weight(.semibold))
                        .foregroundStyle(SemanticColors.role("successText"))
                } else {
                    Button {
                        Task { await toggleRevocationConfirmation(key: rev.id, confirmed: true) }
                    } label: {
                        Text(english ? "Mark Revoked" : "失効確認済みにする")
                            .foregroundStyle(.primary)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.4)))
    }

    private func copyRevocationRequestText(items: [SecretRevocationItem], feedbackKey: String) {
        guard !items.isEmpty else { return }
        var enLines: [String] = []
        var jaLines: [String] = []
        for item in items {
            let badge = remediationIndexBadge(repo: item.repo, file: item.file, title: item.title)
            let codePrefix = badge.isEmpty ? "" : "[\(badge)] "
            let histEn: String = {
                switch item.historyStatus {
                case "purged_from_history": return "Purged from Git history"
                case "head_removed_in_history": return "Removed from HEAD, still in Git history (\(item.historyCommitCount) commits)"
                case "still_in_head": return "Still present in HEAD"
                default: return "Removed from HEAD (verify Git history)"
                }
            }()
            let histJa: String = {
                switch item.historyStatus {
                case "purged_from_history": return "履歴からも完全削除済"
                case "head_removed_in_history": return "HEAD削除済・Git過去履歴に残存（\(item.historyCommitCount)コミット）"
                case "still_in_head": return "HEADに残存"
                default: return "HEAD削除済（Git過去履歴要確認）"
                }
            }()
            let commitPart = item.newCommit.isEmpty ? "" : " (HEAD: `\(item.newCommit)`)"
            enLines.append("- \(codePrefix)`\(item.repo)` · `\(item.file)`\(commitPart)\n  - Finding: \(item.title)\n  - Status: \(histEn)")
            jaLines.append("- \(codePrefix)`\(item.repo)` · `\(item.file)`\(commitPart)\n  - 指摘内容: \(item.title)\n  - 状態: \(histJa)")
        }

        let text = """
        # 🔑 Key Revocation & Git History Cleanup Request (\(items.count) item(s))

        Thank you for removing the exposed credential(s) from the latest code (`HEAD`).
        Because exposed keys remain accessible in Git commit history and remain usable until invalidated on the provider side, please confirm the following:

        \(enLines.joined(separator: "\n"))

        **Action Required**
        1. **Revoke / Rotate** the exposed key(s) in the provider console (AWS IAM / OpenAI / RDS, etc.) and confirm the old key can no longer authenticate.
        2. *(Recommended)* If repository policy requires purging secrets from Git history, rewrite history (e.g. `git filter-repo`) and force-push.

        ---

        # 🔑 キー失効（Revoke / Rotate）および Git 履歴確認のご依頼（\(items.count)件）

        最新コード（`HEAD`）からの秘密情報削除ありがとうございます！
        コードから削除しても **Git の過去コミット履歴にキーが残り、プロバイダ側で無効化するまでは第三者から利用可能な状態** となるため、以下 2 点のご対応・ご確認をお願いいたします。

        \(jaLines.joined(separator: "\n"))

        **ご対応いただきたいこと**
        1. **キーの失効・再発行（Revoke / Rotate）**：AWS IAM / OpenAI / RDS 等の管理画面で該当キーを無効化・ローテーションし、旧キーが使えない状態にしてください。
        2. *（推奨）* 過去履歴からの完全削除が必要な場合は `git filter-repo` 等で履歴から除去のうえ反映してください。
        """

        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copiedRevocationKey = feedbackKey
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) {
            if copiedRevocationKey == feedbackKey {
                copiedRevocationKey = nil
            }
        }
    }

    private func applyMonitorStatusPayload(_ json: [String: Any]) {
        if let enabled = json["enabled"] as? Bool {
            monitorEnabled = enabled
        }
        if let interval = json["interval_sec"] as? Int {
            monitorIntervalSec = interval
        }
        observedHeads = json["observed_heads"] as? [String: String] ?? [:]
        if let generation = json["advisory_generation"] as? Int, generation != advisoryGeneration {
            advisoryGeneration = generation
            coordinator.send("refresh")
            Task { await refreshAspmPortfolio() }
        }
        monitorChecking = json["checking"] as? Bool ?? false
        monitorReauditing = (json["reaudit_total"] as? Int ?? 0) > 0
        monitorCheckCurrent = json[monitorReauditing ? "reaudit_current" : "check_progress_current"] as? Int ?? 0
        monitorCheckTotal = json[monitorReauditing ? "reaudit_total" : "check_progress_total"] as? Int ?? 0
        monitorCheckRepo = json["check_current_repo"] as? String ?? ""
        if let checkTime = json["last_check_time"] as? String {
            monitorLastCheckTime = checkTime
        }
        if let summary = json["last_check_summary"] as? String {
            monitorSummary = summary
        }
        if let syncTime = json["last_sync_time"] as? String, !syncTime.isEmpty {
            lastCompletedSyncAt = syncTime
        }
        monitorLaunchdInstalled = json["launchd_installed"] as? Bool ?? false
        if let updates = json["detected_updates"] as? [[String: Any]] {
            var parsedEvents: [MonitorUpdateEvent] = []
            var newlyDetected: [MonitorUpdateEvent] = []
            for u in updates {
                let repo = u["repo"] as? String ?? ""
                let oldCommit = u["old_commit"] as? String ?? ""
                let newCommit = u["new_commit"] as? String ?? ""
                let detectedAt = u["detected_at"] as? String ?? ""
                let key = u["event_id"] as? String ?? "\(repo)|\(newCommit)|\(detectedAt)"
                let rawResolved = u["resolved_findings"] as? [[String: Any]] ?? []
                let resolvedItems = rawResolved.map { rf in
                    ResolvedFindingSummary(
                        title: rf["title"] as? String ?? "",
                        file: rf["file"] as? String ?? "",
                        severity: rf["severity"] as? String ?? "info",
                        requiresRevoke: rf["requires_revoke"] as? Bool ?? false
                    )
                }
                let evt = MonitorUpdateEvent(
                    blocked: u["verification_blocked"] as? Bool ?? false,
                    remaining: u["persisting_count"] as? Int ?? 0,
                    revision: u["commit_sha"] as? String ?? newCommit,
                    failedAt: u["failed_at"] as? String ?? "",
                    id: key,
                    repo: repo,
                    oldCommit: oldCommit,
                    newCommit: newCommit,
                    findings: u["findings"] as? Int ?? 0,
                    resolvedCount: u["resolved_count"] as? Int ?? resolvedItems.count,
                    resolvedHighCount: u["resolved_high_count"] as? Int ?? 0,
                    newCount: u["new_count"] as? Int ?? 0,
                    detectedAt: detectedAt,
                    committedAt: u["committed_at"] as? String ?? "",
                    completedAt: u["completed_at"] as? String ?? "",
                    phase: u["phase"] as? String ?? "legacy",
                    failure: u.filter { ["error_step","error_code","timeout_seconds","elapsed_seconds"].contains($0.key) },
                    partial: u["history_partial"] as? Bool ?? false,
                    resolvedFindings: resolvedItems
                )
                if !repo.isEmpty {
                    parsedEvents.append(evt)
                    if ["completed", "legacy"].contains(evt.phase) && !seenMonitorUpdateKeys.contains(key) {
                        seenMonitorUpdateKeys.insert(key)
                        newlyDetected.append(evt)
                    }
                }
            }
            if !parsedEvents.isEmpty {
                monitorUpdates = parsedEvents
            }
            if !newlyDetected.isEmpty {
                coordinator.send("refresh")
                // Notification preferences and delivery are handled by the monitor.
                Task { @MainActor in
                    if let id = selectedRepositoryID, repoAuditLoadedId == id {
                        await loadNativeRepoAudit(diagramId: id, force: true)
                    }
                    await refreshAspmPortfolio()
                    await refreshRemediationRequests()
                    await refreshSimpleActionableFindings()
                }
            }
        }
        if let rawRevocations = json["revocation_checks"] as? [[String: Any]] {
            revocationChecks = rawRevocations.compactMap { item in
                guard let key = item["key"] as? String, !key.isEmpty else { return nil }
                return SecretRevocationItem(
                    id: key,
                    repo: item["repo"] as? String ?? "",
                    title: item["title"] as? String ?? "",
                    file: item["file"] as? String ?? "",
                    severity: item["severity"] as? String ?? "critical",
                    newCommit: item["new_commit"] as? String ?? "",
                    resolvedAt: item["resolved_at"] as? String ?? "",
                    revokedConfirmed: item["revoked_confirmed"] as? Bool ?? false,
                    confirmedAt: item["confirmed_at"] as? String,
                    historyStatus: item["history_status"] as? String ?? "unavailable",
                    historyCommitCount: item["history_commit_count"] as? Int ?? 0,
                    liveCheckStatus: item["live_check_status"] as? String ?? "",
                    liveCheckMessage: item["live_check_message"] as? String ?? ""
                )
            }
        }
    }

    private func runLiveRevocationCheck(key: String) async {
        guard backend.isReady, checkingRevocationKey == nil else { return }
        checkingRevocationKey = key
        defer { checkingRevocationKey = nil }
        if let json = try? await requestJSON("/api/monitor/revoke-check", body: ["key": key]) {
            applyMonitorStatusPayload(json)
        }
    }

    private func toggleRevocationConfirmation(key: String, confirmed: Bool) async {
        guard backend.isReady else { return }
        if let json = try? await requestJSON("/api/monitor/revoke", body: [
            "key": key,
            "confirmed": confirmed,
        ]) {
            applyMonitorStatusPayload(json)
        }
    }

    private func fetchMonitorStatus() async {
        guard backend.isReady else { return }
        if let json = try? await requestJSON("/api/monitor/status") {
            applyMonitorStatusPayload(json)
        }
    }

    private func updateMonitorConfig(enabled: Bool, intervalSec: Int) async {
        guard backend.isReady else { return }
        if let json = try? await requestJSON("/api/monitor/config", body: [
            "enabled": enabled,
            "interval_sec": intervalSec,
        ]) {
            applyMonitorStatusPayload(json)
        }
    }

    private func triggerMonitorCheckNow() async {
        guard backend.isReady && !monitorChecking else { return }
        monitorChecking = true
        if let json = try? await requestJSON("/api/monitor/check", body: [:]) {
            applyMonitorStatusPayload(json)
        }
        for _ in 0..<300 {
            try? await Task.sleep(for: .seconds(1))
            guard let status = try? await requestJSON("/api/monitor/status") else { break }
            applyMonitorStatusPayload(status)
            if !(status["checking"] as? Bool ?? false) {
                break
            }
        }
        monitorChecking = false
    }

    private func auditProgressButton(_ progress: SyncProgressInfo) -> some View {
        let running = progress.status == "running"
        let done = progress.status == "completed"
        let label = running ? (english ? "Analyzing" : "解析中")
            : done ? (english ? "Done" : "完了") : (english ? "Stopped" : "停止")
        return Button {
            showingAuditLog.toggle()
        } label: {
            HStack(spacing: 5) {
                Text(label)
                Text("\(progress.completed)/\(progress.total)").monospacedDigit()
                Image(systemName: "chevron.down").font(.caption2)
            }
            .font(.callout.weight(.medium))
            .lineLimit(1)
            .minimumScaleFactor(0.8)
            .frame(maxWidth: .infinity, minHeight: 24)
            .background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 6))
            .overlay(alignment: .bottom) {
                if running {
                    ProgressView(value: Double(max(0, min(progress.completed, progress.total))),
                                 total: Double(max(1, progress.total)))
                        .progressViewStyle(.linear).controlSize(.mini)
                        .padding(.horizontal, 5)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(english ? "Show audit log and estimated time" : "監査ログと残り時間を表示")
        .popover(isPresented: $showingAuditLog, arrowEdge: .bottom) {
            VStack(alignment: .trailing) {
                liveSyncProgressCard(progress)
                if !running {
                    Button(english ? "Dismiss" : "閉じる") {
                        showingAuditLog = false
                        syncProgress = nil
                    }
                }
            }.frame(width: 440).padding(12)
        }
        .onChange(of: showingAuditLog) { _, open in
            if !open && syncProgress?.status == "completed" { syncProgress = nil }
        }
        .onDisappear { showingAuditLog = false }
    }

    @ViewBuilder
    private func liveSyncProgressCard(_ progress: SyncProgressInfo) -> some View {
        let isRunning = progress.status == "running"
        let etaLabel: String = {
            guard isRunning else {
                if progress.status != "completed" { return english ? "Stopped" : "停止" }
                return english ? "Completed" : "完了"
            }
            guard let eta = progress.etaSeconds, eta > 0 else {
                return english ? "Estimating…" : "計測中…"
            }
            if eta >= 60 {
                let mins = eta / 60
                let secs = eta % 60
                return english ? "ETA: ~\(mins)m \(secs)s" : "残り目安: 約 \(mins)分\(secs)秒"
            }
            return english ? "ETA: ~\(eta)s" : "残り目安: 約 \(eta)秒"
        }()

        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    if isRunning {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: progress.status == "completed" ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(SemanticColors.role(progress.status == "completed" ? "successText" : "dangerText"))
                    }
                    Text(
                        isRunning
                            ? (english ? "Live Security Audit Progress" : "リアルタイム監査ログ・進捗")
                            : (english ? "Audit Run Summary" : "今回の監査実行ログ")
                    )
                    .uiFont(.subheadline.weight(.semibold))
                    Spacer()
                    Text("\(progress.completed) / \(max(1, progress.total))")
                        .uiFont(.caption.monospacedDigit().weight(.semibold))
                        .foregroundStyle(SemanticColors.role("actionText"))
                    Text("· \(etaLabel)")
                        .uiFont(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                ProgressView(
                    value: Double(min(progress.completed, max(1, progress.total))),
                    total: Double(max(1, progress.total))
                )
                .tint(SemanticColors.role(isRunning ? "actionText" : progress.status == "completed" ? "successText" : "dangerText"))

                if !progress.currentRepo.isEmpty || !progress.currentStage.isEmpty {
                    HStack(spacing: 6) {
                        if !progress.currentRepo.isEmpty {
                            Text(progress.currentRepo)
                                .uiFont(.caption.monospaced().weight(.semibold))
                                .lineLimit(1)
                        }
                        if !progress.currentStage.isEmpty {
                            Text("— \(progress.currentStage)")
                                .uiFont(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                }

                if !progress.logs.isEmpty {
                    ScrollViewReader { proxy in
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 3) {
                                ForEach(Array(progress.logs.enumerated()), id: \.offset) { idx, line in
                                    Text(line)
                                        .uiFont(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .id(idx)
                                }
                            }
                            .padding(8)
                        }
                        .frame(height: 108)
                        .background(Color(nsColor: .textBackgroundColor).opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.4)))
                        .onChange(of: progress.logs.count) { _, newCount in
                            if newCount > 0 {
                                withAnimation(.easeOut(duration: 0.15)) {
                                    proxy.scrollTo(newCount - 1, anchor: .bottom)
                                }
                            }
                        }
                    }
                }
            }
            .padding(12)
        }
    }

    private func reloadAndAnalyzeRepositories(force: Bool = false, tier: String? = nil) async {
        guard !refreshingList else { return }
        refreshingList = true
        reverifyingTier = tier?.uppercased()
        let tierLabel = tier?.uppercased()
        listRefreshNote = tierLabel != nil
            ? (english ? "Re-verifying \(tierLabel!) repositories…" : "\(tierLabel!) 該当リポジトリを再検査しています…")
            : (force
                ? (english ? "Starting forced full re-analysis…" : "強制フル再解析を開始しています…")
                : (english ? "Starting analysis…" : "解析を開始しています…"))
        syncProgress = SyncProgressInfo(
            status: "running",
            total: max(1, dashboardRepositories.count),
            completed: 0,
            currentRepo: "",
            currentStage: english ? "Preparing repositories…" : "対象リポジトリを準備中…",
            etaSeconds: nil,
            logs: [
                tierLabel != nil
                    ? (english ? "▶ Starting forced re-verification for \(tierLabel!) findings…" : "▶ \(tierLabel!) 指摘の再検査（強制再スキャン）を開始しています…")
                    : (force
                        ? (english ? "▶ Starting forced full security audit (no skips)…" : "▶ 強制フル再解析を開始しています（スキップなし）…")
                        : (english ? "▶ Starting security audit…" : "▶ セキュリティ監査を開始しています…"))
            ]
        )
        defer {
            refreshingList = false
            reverifyingTier = nil
        }

        do {
            var payload: [String: Any] = ["lang": english ? "en" : "ja"]
            if force || tierLabel != nil { payload["force"] = true }
            if let t = tierLabel { payload["tier"] = t }
            if tierLabel == nil && dastTargetCount > 0 && !dastScanning {
                Task { await runDastScan(scanAll: true, specificUrl: nil) }
            }
            let syncResp = try await requestJSON("/api/sync", body: payload)
            let jobId = syncResp["job_id"] as? String ?? ""
            var summary: String?
            if !jobId.isEmpty {
                listRefreshNote = english ? "Analyzing repositories…" : "全リポジトリを解析中…"
                var attempt = 0
                var consecutiveFailures = 0
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(1))
                    attempt += 1
                    guard let statusResp = try? await requestJSON("/api/sync/status?job_id=\(jobId)") else {
                        consecutiveFailures += 1
                        if consecutiveFailures >= 30 { break }
                        continue
                    }
                    consecutiveFailures = 0
                    let status = statusResp["status"] as? String ?? ""
                    let total = statusResp["total"] as? Int ?? max(1, dashboardRepositories.count)
                    let completed = statusResp["completed"] as? Int ?? 0
                    let currentRepo = statusResp["current_repo"] as? String ?? ""
                    let currentStage = statusResp["current_stage"] as? String ?? ""
                    let etaSeconds = statusResp["eta_seconds"] as? Int
                    let logs = statusResp["logs"] as? [String] ?? []
                    if status == "completed", let syncTime = statusResp["last_sync_time"] as? String, !syncTime.isEmpty {
                        lastCompletedSyncAt = syncTime
                    }
                    syncProgress = SyncProgressInfo(
                        status: status,
                        total: total,
                        completed: completed,
                        currentRepo: currentRepo,
                        currentStage: currentStage,
                        etaSeconds: etaSeconds,
                        logs: logs
                    )
                    if attempt % 3 == 2 {
                        coordinator.send("refresh")
                    }
                    if status == "completed" || status == "error" {
                        if let ok = statusResp["succeeded"] as? Int,
                           let skipped = statusResp["skipped"] as? Int,
                           let failed = statusResp["failed"] as? Int {
                            summary = english ? "Audited \(ok) · Skipped \(skipped) · Failed \(failed)"
                                : "解析 \(ok)件・スキップ \(skipped)件・失敗 \(failed)件"
                        }
                        break
                    }
                    if status != "running" {
                        break
                    }
                }
            }
            guard let summary else {
                syncProgress = nil
                listRefreshNote = english ? "Unable to confirm analysis status." : "解析の終了を確認できませんでした。"
                coordinator.send("refresh")
                return
            }
            let successful = syncProgress?.status == "completed"
            await withCheckedContinuation { continuation in
                coordinator.send("refresh") {
                    continuation.resume()
                }
            }
            listRefreshNote = english ? "Correlating live threat feeds…" : "最新脅威フィードを照合中…"
            await refreshThreatFeed(force: true)
            await refreshAspmPortfolio()
            await refreshRemediationRequests()
            if let activeFilter = drilldownFilter {
                openDrilldown(tier: activeFilter.tier, title: activeFilter.title)
            }
            listRefreshNote = summary
            AppNotificationManager.sendAnalysisCompleted(
                title: successful ? (english ? "Analysis Complete" : "RepoAUDT Mac 解析完了")
                    : (english ? "Analysis errors" : "RepoAUDT Mac 解析に失敗した項目があります"),
                body: summary
            )
            Task {
                try? await Task.sleep(for: .seconds(6))
                if syncProgress?.status == "completed" && !showingAuditLog {
                    withAnimation(.easeOut(duration: 0.25)) {
                        syncProgress = nil
                    }
                }
            }
        } catch {
            syncProgress = nil
            listRefreshNote = error.localizedDescription
        }
    }

    private func exportAuditPdfReport(repo: String = "", client: Bool = false, reportID: String? = nil, final: Bool = false) async {
        guard !copyingHighRiskReport else { return }
        copyingHighRiskReport = true
        highRiskCopyStatus = nil
        defer { copyingHighRiskReport = false }

        do {
            let langParam = english ? "en" : "ja"
            let json: [String: Any]
            if client, let reportID, !reportID.isEmpty {
                json = try await requestJSON("/api/report/client-pdf-html", body: [
                    "report_id": reportID,
                    "lang": langParam,
                    "final": final,
                ])
            } else {
                var components = URLComponents()
                components.path = client ? "/api/report/client-pdf-html" : "/api/report/pdf-html"
                components.queryItems = [URLQueryItem(name: "lang", value: langParam)]
                if !repo.isEmpty { components.queryItems?.append(URLQueryItem(name: "repo", value: repo)) }
                json = try await requestJSON(components.string ?? "")
            }
            let pages = client ? (json["pages"] as? [String] ?? []) : [json["html"] as? String ?? ""]
            guard !pages.isEmpty, pages.allSatisfy({ !$0.isEmpty }) else {
                highRiskCopyStatus = json["error"] as? String ?? (english ? "Failed to build PDF HTML" : "PDF テンプレート生成に失敗しました")
                return
            }
            var rendered: [Data] = []
            for html in pages {
                let data: Data = try await withCheckedThrowingContinuation { continuation in
                    DispatchQueue.main.async {
                        PdfWebViewRenderer().render(html: html) { continuation.resume(with: $0) }
                    }
                }
                rendered.append(data)
            }
            let pdfData: Data
            if client {
                let combined = PDFDocument()
                for data in rendered {
                    guard let doc = PDFDocument(data: data), doc.pageCount > 0 else {
                        throw CocoaError(.fileReadCorruptFile)
                    }
                    for pageIdx in 0..<doc.pageCount {
                        if let page = doc.page(at: pageIdx) {
                            combined.insert(page, at: combined.pageCount)
                        }
                    }
                }
                guard combined.pageCount > 0, let data = combined.dataRepresentation() else {
                    throw CocoaError(.fileWriteUnknown)
                }
                pdfData = data
            } else {
                pdfData = rendered[0]
            }

            let saveURL: URL? = await MainActor.run {
                let panel = NSSavePanel()
                panel.allowedContentTypes = [.pdf]
                let safeSlug = repo.isEmpty ? "RepoAUDT-All" : repo.replacingOccurrences(of: "/", with: "-")
                let suffix = client ? (final ? "Client-Security-Review" : "Client-Security-Review-Draft") : "Security-Audit-Report"
                panel.nameFieldStringValue = "\(safeSlug)-\(suffix).pdf"
                panel.canCreateDirectories = true
                return panel.runModal() == .OK ? panel.url : nil
            }
            guard let targetURL = saveURL else { return }
            try pdfData.write(to: targetURL, options: .atomic)
            NSWorkspace.shared.activateFileViewerSelecting([targetURL])
            highRiskCopyStatus = english ? "✓ Saved PDF report" : "✓ PDF報告書を保存しました"
        } catch {
            highRiskCopyStatus = error.localizedDescription
        }
    }

    private func exportMaskedFindings(format: String) async {
        guard !copyingHighRiskReport else { return }
        copyingHighRiskReport = true
        highRiskCopyStatus = nil
        defer { copyingHighRiskReport = false }

        do {
            let fmt = format.lowercased() == "csv" ? "csv" : "json"
            guard let reqURL = URL(string: "http://127.0.0.1:\(backend.port)/api/findings/export?format=\(fmt)") else { return }
            let (data, resp) = try await URLSession.shared.data(from: reqURL)
            if let http = resp as? HTTPURLResponse, http.statusCode != 200 {
                highRiskCopyStatus = english ? "Export failed (HTTP \(http.statusCode))" : "エクスポートに失敗しました (HTTP \(http.statusCode))"
                return
            }
            let saveURL: URL? = await MainActor.run {
                let panel = NSSavePanel()
                panel.allowedContentTypes = fmt == "csv" ? [.commaSeparatedText] : [.json]
                panel.nameFieldStringValue = "RepoAUDT-Findings-Masked.\(fmt)"
                panel.canCreateDirectories = true
                return panel.runModal() == .OK ? panel.url : nil
            }
            guard let targetURL = saveURL else { return }
            try data.write(to: targetURL, options: .atomic)
            NSWorkspace.shared.activateFileViewerSelecting([targetURL])
            highRiskCopyStatus = english ? "✓ Saved masked \(fmt.uppercased())" : "✓ マスク済み \(fmt.uppercased()) を保存しました"
        } catch {
            highRiskCopyStatus = error.localizedDescription
        }
    }

    private func copySlackDigestReport() async {
        guard !copyingHighRiskReport else { return }
        copyingHighRiskReport = true
        highRiskCopyStatus = nil
        defer { copyingHighRiskReport = false }

        do {
            let json = try await requestJSON("/api/report/slack?lang=both")
            let markdown = json["markdown"] as? String ?? ""
            let pb = NSPasteboard.general
            pb.clearContents()
            pb.setString(markdown, forType: .string)
            highRiskCopyStatus = english ? "✓ Copied Slack digest (EN + JA)" : "✓ Slackサマリー（英日併記）をコピーしました"
            Task {
                try? await Task.sleep(for: .seconds(4))
                if highRiskCopyStatus != nil {
                    highRiskCopyStatus = nil
                }
            }
        } catch {
            highRiskCopyStatus = error.localizedDescription
        }
    }

    private func copyHighRiskReport() async {
        guard !copyingHighRiskReport else { return }
        copyingHighRiskReport = true
        highRiskCopyStatus = nil
        defer { copyingHighRiskReport = false }

        do {
            let state = try await requestJSON("/api/state")
            let diagrams = state["diagrams"] as? [[String: Any]] ?? []
            var sections: [String] = []
            var crossRepoRows: [(tierRank: Int, kevRank: Int, confRank: Int, sevRank: Int, epss: Double, tier: String, repo: String, title: String, file: String, action: String)] = []
            var totalHighFindings = 0
            var affectedRepos = 0

            for d in diagrams {
                if (d["is_root"] as? Bool) == true { continue }
                let repoName = (d["repo"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let githubUrl = (d["github_url"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let rev = d["source_revision"] as? [String: Any]
                let commitHash = (rev?["commit_sha"] as? String) ?? (d["commit_hash"] as? String ?? "")
                let cr = d["coderabbit"] as? [String: Any]
                let actionItems = cr?["action_items"] as? [[String: Any]] ?? []
                let findings = cr?["findings"] as? [[String: Any]] ?? []

                var seenKeys = Set<String>()
                var highItems: [[String: Any]] = []
                for item in actionItems + findings {
                    if (item["suppressed"] as? Bool) == true { continue }
                    let sev = (item["severity"] as? String ?? "").lowercased()
                    let tier = (item["priority_tier"] as? String ?? "").uppercased()
                    if !tier.isEmpty {
                        guard tier == "P0" || tier == "P1" else { continue }
                    } else {
                        guard sev == "critical" || sev == "high" else { continue }
                    }
                    let title = item["title"] as? String ?? ""
                    let file = item["file"] as? String ?? ""
                    let shortFileKey = file.components(separatedBy: " (Target:").first ?? file
                    let cve = item["cve"] as? String ?? ""
                    let fp = (item["fingerprint"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    let key = fp.isEmpty ? "\(title)|\(shortFileKey)|\(cve)" : "\(fp)|\(shortFileKey)"
                    if seenKeys.contains(key) { continue }
                    seenKeys.insert(key)
                    highItems.append(item)
                }

                highItems.sort { lhs, rhs in
                    let sortTuple: ([String: Any]) -> (Int, Int, Int, Int, Double) = { it in
                        let tRank: Int = {
                            switch (it["priority_tier"] as? String ?? "P2").uppercased() {
                            case "P0": return 0
                            case "P1": return 1
                            case "P2": return 2
                            default: return 3
                            }
                        }()
                        let kRank = (it["in_cisa_kev"] as? Bool) == true ? 0 : 1
                        let cRank: Int = {
                            switch (it["confidence"] as? String ?? "medium").lowercased() {
                            case "high": return 0
                            case "medium": return 1
                            default: return 2
                            }
                        }()
                        let sRank: Int = {
                            switch (it["severity"] as? String ?? "medium").lowercased() {
                            case "critical": return 0
                            case "high": return 1
                            case "medium": return 2
                            default: return 3
                            }
                        }()
                        let epss = (it["epss_score"] as? Double) ?? 0.0
                        return (tRank, kRank, cRank, sRank, -epss)
                    }
                    return sortTuple(lhs) < sortTuple(rhs)
                }

                guard !highItems.isEmpty else { continue }
                affectedRepos += 1
                totalHighFindings += highItems.count

                var repoLines: [String] = []
                repoLines.append("## \(repoName.isEmpty ? githubUrl : repoName) (\(highItems.count))")
                if !githubUrl.isEmpty { repoLines.append("- **Repository URL**: \(githubUrl)") }
                if !commitHash.isEmpty { repoLines.append("- **Commit**: `\(commitHash)`") }

                for (idx, item) in highItems.enumerated() {
                    let sev = (item["severity"] as? String ?? "high").uppercased()
                    let tier = (item["priority_tier"] as? String ?? "").uppercased()
                    let tierPrefix = tier.isEmpty ? "" : "[\(tier)] "
                    let kevTag = (item["in_cisa_kev"] as? Bool) == true ? " 🔥[CISA KEV]" : ""
                    let newTag = (item["is_new"] as? Bool) == true ? " 🆕[NEW]" : ""
                    let title = item["title"] as? String ?? "Finding"
                    let file = item["file"] as? String ?? ""
                    let desc = item["desc"] as? String ?? (item["comment"] as? String ?? "")
                    let reason = item["priority_reason"] as? String ?? ""
                    let reachability = item["reachability"] as? String ?? ""
                    let diff = item["diff"] as? String ?? ""
                    let fixCmd = item["fix_cmd"] as? String ?? ""
                    let officialSource = item["official_source"] as? String ?? ""
                    let displayRepo = repoName.isEmpty ? githubUrl : repoName
                    let tRank = tier == "P0" ? 0 : 1
                    let shortFile = file.components(separatedBy: " (Target:").first ?? file
                    let isInspectOnlyCmd = fixCmd.hasPrefix("sed -n") || fixCmd.hasPrefix("cat ") || fixCmd.hasPrefix("head ") || fixCmd.hasPrefix("grep ")
                    let fallbackAction: String = {
                        if tier == "P0" {
                            return english ? "Revoke/rotate immediately & purge from Git" : "即時無効化・ローテーション＆Git履歴から削除"
                        }
                        if shortFile.contains(".github/workflows/") || title.contains("シェルインジェクション") || title.lowercased().contains("shell injection") {
                            return english ? "Move ${{ ... }} to step env: and reference as $VAR / process.env" : "env: に定義して $VAR / process.env 経由で参照"
                        }
                        return reason.isEmpty ? (english ? "Upgrade to fixed version" : "安全版へ更新・修正") : reason
                    }()
                    let shortAction = (fixCmd.isEmpty || isInspectOnlyCmd) ? fallbackAction : fixCmd
                    let kRank = (item["in_cisa_kev"] as? Bool) == true ? 0 : 1
                    let cRank: Int = {
                        switch (item["confidence"] as? String ?? "medium").lowercased() {
                        case "high": return 0
                        case "medium": return 1
                        default: return 2
                        }
                    }()
                    let sRank: Int = {
                        switch sev.lowercased() {
                        case "critical": return 0
                        case "high": return 1
                        case "medium": return 2
                        default: return 3
                        }
                    }()
                    let epssVal = (item["epss_score"] as? Double) ?? 0.0
                    crossRepoRows.append((
                        tierRank: tRank,
                        kevRank: kRank,
                        confRank: cRank,
                        sevRank: sRank,
                        epss: epssVal,
                        tier: tier.isEmpty ? (sev == "critical" ? "P0" : "P1") : tier,
                        repo: displayRepo,
                        title: title.replacingOccurrences(of: "|", with: "/"),
                        file: shortFile.replacingOccurrences(of: "|", with: "/"),
                        action: shortAction.replacingOccurrences(of: "|", with: "/").replacingOccurrences(of: "\n", with: " ")
                    ))

                    repoLines.append("")
                    let conf = ((item["confidence"] as? String) ?? "medium").capitalized
                    let evList = (item["priority_evidence"] as? [String]) ?? []
                    let evStr = evList.isEmpty ? "" : " · Evidence: " + evList.joined(separator: ", ")
                    repoLines.append("### \(idx + 1). \(tierPrefix)(Confidence: \(conf)) [\(sev)]\(kevTag)\(newTag) \(title)")
                    if !reason.isEmpty { repoLines.append("- **Priority Reason**: \(reason)\(evStr)") }
                    if !reachability.isEmpty { repoLines.append("- **Reachability**: `\(reachability)`") }
                    if !file.isEmpty { repoLines.append("- **File**: `\(file)`") }
                    if !officialSource.isEmpty { repoLines.append("- **Reference**: \(officialSource)") }
                    if !desc.isEmpty { repoLines.append("- **Details**: \(desc)") }
                    if !diff.isEmpty {
                        repoLines.append("```diff\n\(diff)\n```")
                    }
                    if !fixCmd.isEmpty {
                        repoLines.append("```bash\n\(fixCmd)\n```")
                    }
                }
                sections.append(repoLines.joined(separator: "\n"))
            }

            let header = english
                ? "# 🛡️ RepoAUDT Mac — Critical & High-Risk Audit Report\n\n- **Affected Repositories**: \(affectedRepos)\n- **Total Critical / High Findings**: \(totalHighFindings)\n"
                : "# 🛡️ RepoAUDT Mac — 重大・高リスク一括監査レポート\n\n- **対象リポジトリ数**: \(affectedRepos) 件\n- **重大・高リスク指摘合計**: \(totalHighFindings) 件\n"

            var threatFeedSection = ""
            if let tf = try? await requestJSON("/api/threat-feed") {
                let sources = tf["sources"] as? [String: Any] ?? [:]
                let kevInfo = sources["cisa_kev"] as? [String: Any] ?? [:]
                let ghsaInfo = sources["ghsa_critical"] as? [String: Any] ?? [:]
                let kevCount = kevInfo["count"] as? Int ?? 0
                let ghsaCount = ghsaInfo["count"] as? Int ?? 0
                let fetchedAt = tf["fetched_at"] as? String ?? ""
                let scannedRepos = tf["scanned_repos"] as? Int ?? diagrams.count
                let matchedCount = tf["matched_count"] as? Int ?? 0
                let rawItems = tf["items"] as? [[String: Any]] ?? []
                let matchedItems = rawItems.filter { ($0["match_status"] as? String ?? "not_affected") != "not_affected" }

                var tfLines: [String] = []
                if english {
                    tfLines.append("## 🌐 Live Threat Intelligence Correlation (CISA KEV / GHSA Critical)")
                    tfLines.append("")
                    tfLines.append("- **Feeds Checked**: CISA KEV (\(kevCount)) + GHSA Critical (\(ghsaCount)) · **Scanned Repos**: \(scannedRepos)" + (fetchedAt.isEmpty ? "" : " · **Fetched**: `\(fetchedAt)`"))
                    tfLines.append("- **Matched Active Threats**: **\(matchedCount)**" + (matchedCount == 0 ? " (No saved repositories matched current Critical/KEV threats)" : ""))
                } else {
                    tfLines.append("## 🌐 ライブ脅威インテリジェンス照合（CISA KEV / GHSA Critical）")
                    tfLines.append("")
                    tfLines.append("- **照合フィード**: CISA KEV（\(kevCount) 件）+ GHSA Critical（\(ghsaCount) 件） · **照合対象リポジトリ**: \(scannedRepos) 件" + (fetchedAt.isEmpty ? "" : " · **取得時刻**: `\(fetchedAt)`"))
                    tfLines.append("- **影響該当件数**: **\(matchedCount) 件**" + (matchedCount == 0 ? "（現時点で保存済みリポジトリへの該当なし）" : ""))
                }
                if !matchedItems.isEmpty {
                    tfLines.append("")
                    tfLines.append(english ? "| Status | Source | ID | Threat | Matched Repositories |" : "| 判定 | ソース | ID | 脆弱性 | 該当リポジトリ |")
                    tfLines.append("| --- | --- | --- | --- | --- |")
                    for it in matchedItems.prefix(20) {
                        let st = (it["match_status"] as? String ?? "") == "confirmed"
                            ? (english ? "CONFIRMED" : "CVE一致")
                            : (english ? "STACK MATCH" : "技術一致")
                        let src = it["source"] as? String ?? ""
                        let cid = it["cve"] as? String ?? (it["id"] as? String ?? "")
                        let ttl = (it["title"] as? String ?? "").replacingOccurrences(of: "|", with: "/")
                        let repos = ((it["matched_repos"] as? [[String: Any]]) ?? []).compactMap { $0["repo"] as? String }.joined(separator: ", ")
                        tfLines.append("| **\(st)** | `\(src)` | `\(cid)` | \(ttl) | `\(repos)` |")
                    }
                }
                threatFeedSection = "\n" + tfLines.joined(separator: "\n") + "\n"
            }

            var summaryTable = ""
            if !crossRepoRows.isEmpty {
                let sortedRows = crossRepoRows.sorted {
                    ($0.tierRank, $0.kevRank, $0.confRank, $0.sevRank, -$0.epss, "\($0.repo)|\($0.file)|\($0.title)")
                        < ($1.tierRank, $1.kevRank, $1.confRank, $1.sevRank, -$1.epss, "\($1.repo)|\($1.file)|\($1.title)")
                }
                var tierCounters: [String: Int] = [:]
                var tbl: [String] = [
                    english ? "## 🚨 Cross-Repository P0 / P1 Top Summary" : "## 🚨 全リポジトリ横断 P0 / P1 サマリー",
                    "",
                    english ? "| ID | Priority | Repository | Finding | Target File | Recommended Action |" : "| ID | 優先度 | リポジトリ | 指摘タイトル | 対象ファイル | 推奨アクション |",
                    "| --- | --- | --- | --- | --- | --- |"
                ]
                for row in sortedRows {
                    let nextIdx = (tierCounters[row.tier] ?? 0) + 1
                    tierCounters[row.tier] = nextIdx
                    let code = String(format: "%@-%02d", row.tier, nextIdx)
                    tbl.append("| `\(code)` | **\(row.tier)** | `\(row.repo)` | \(row.title) | `\(row.file)` | `\(row.action)` |")
                }
                summaryTable = "\n" + tbl.joined(separator: "\n") + "\n"
            }
            let report = sections.isEmpty
                ? header + threatFeedSection + (english ? "\nNo Critical or High findings." : "\n重大・高リスクの指摘はありません。")
                : header + threatFeedSection + summaryTable + "\n---\n\n" + sections.joined(separator: "\n\n---\n\n")

            let pb = NSPasteboard.general
            pb.clearContents()
            pb.setString(report, forType: .string)

            highRiskCopyStatus = english
                ? "✓ Copied (\(totalHighFindings) findings)"
                : "✓ コピーしました (\(totalHighFindings)件)"
            Task {
                try? await Task.sleep(for: .seconds(4))
                if highRiskCopyStatus != nil {
                    highRiskCopyStatus = nil
                }
            }
        } catch {
            highRiskCopyStatus = error.localizedDescription
        }
    }

    private func postRepositoryAction(_ path: String, body: [String: Any]) async throws {
        _ = try await requestJSON(path, body: body)
    }

    private func checkForAppUpdates() async {
        guard !checkingAppUpdate && !applyingAppUpdate else { return }
        checkingAppUpdate = true
        defer { checkingAppUpdate = false }
        do {
            let json = try await requestJSON("/api/app/update/check")
            let available = json["update_available"] as? Bool ?? false
            let localCommit = json["local_commit"] as? String ?? ""
            let remoteCommit = json["remote_commit"] as? String ?? ""
            let behindCount = json["behind_count"] as? Int ?? 0
            let latestMessage = json["latest_message"] as? String ?? ""
            let dirty = json["dirty"] as? Bool ?? false

            if available {
                appUpdatePrompt = AppUpdateInfo(
                    localCommit: localCommit,
                    remoteCommit: remoteCommit,
                    behindCount: behindCount,
                    latestMessage: latestMessage,
                    dirty: dirty
                )
            } else {
                appUpdateStatusMessage = english
                    ? "RepoAUDT Mac is up to date (\(localCommit))."
                    : "RepoAUDT Mac は最新です (\(localCommit))。"
            }
            await refreshDashboardVersionHeader()
        } catch {
            appUpdateStatusMessage = error.localizedDescription
        }
    }

    private func applyAppUpdate() async {
        guard !applyingAppUpdate else { return }
        applyingAppUpdate = true
        defer { applyingAppUpdate = false }
        do {
            let json = try await requestJSON("/api/app/update/apply", body: [:])
            if json["already_latest"] as? Bool == true {
                let commit = json["local_commit"] as? String ?? ""
                appUpdateStatusMessage = english
                    ? "RepoAUDT Mac is already up to date (\(commit))."
                    : "RepoAUDT Mac はすでに最新です (\(commit))。"
            } else {
                appUpdateStatusMessage = english
                    ? "Updating and rebuilding RepoAUDT Mac… It will relaunch automatically when finished."
                    : "アップデートと再ビルドを開始しました。完了後に自動で再起動します。"
            }
        } catch {
            appUpdateStatusMessage = error.localizedDescription
        }
    }

    @discardableResult
    private func requestJSON(_ path: String, body: [String: Any]? = nil) async throws -> [String: Any] {
        guard let url = URL(string: "http://127.0.0.1:\(backend.port)\(path)") else {
            throw URLError(.badURL)
        }
        var request = URLRequest(url: url)
        request.timeoutInterval = 180
        if let body {
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
        }

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw NSError(domain: "RepoAUDT", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: english ? "Invalid response from local engine." : "ローカルエンジンから無効な応答が返されました。"])
        }
        let statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
        if statusCode != 200 || (json["ok"] as? Bool) == false {
            let msg = (json["error"] as? String)
                ?? (json["message"] as? String)
                ?? (english ? "Request failed (HTTP \(statusCode))." : "リクエストに失敗しました (HTTP \(statusCode))。")
            throw NSError(domain: "RepoAUDT", code: 2, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        return json
    }

    private func refreshAspmPortfolio() async {
        guard backend.isReady else { return }
        do {
            let json = try await requestJSON("/api/aspm")
            guard let rawRepos = json["repos"] as? [[String: Any]] else { return }
            let parsed: [AspmRepoItem] = rawRepos.map { d in
                let cov = d["coverage"] as? [String: [String: Any]] ?? [:]
                let icon: (String) -> String = { key in
                    let st = (cov[key]?["status"] as? String) ?? "unscanned"
                    switch st {
                    case "clean": return "✅"
                    case "issues": return "⚠️"
                    case "failed": return "❌"
                    case "partial": return "◐"
                    case "not_applicable": return "➖"
                    default: return "⬜"
                    }
                }
                let counts = d["counts"] as? [String: Any] ?? [:]
                let compact = "Sec:\(icon("secrets")) SCA:\(icon("sca")) SAST:\(icon("sast")) CI:\(icon("cicd")) IaC:\(icon("iac")) GH:\(icon("posture"))"
                return AspmRepoItem(
                    id: (d["id"] as? String) ?? UUID().uuidString,
                    repo: (d["repo"] as? String) ?? "Repository",
                    criticality: (d["criticality"] as? String) ?? "tier2_internal",
                    riskScore: (d["risk_score"] as? Int) ?? 0,
                    releaseGate: (d["release_gate"] as? String) ?? "UNKNOWN",
                    coverage: cov.mapValues { $0["execution"] as? String ?? "unscanned" }
                        .merging(d["engines"] as? [String:String] ?? [:]) { old, _ in old },
                    incomplete: d["incomplete"] as? Bool ?? true,
                    sha: d["audit_sha"] as? String ?? "",
                    syncFailed: d["sync_failed"] as? Bool ?? false,
                    gateReasons: (d["gate_reasons"] as? [String]) ?? [],
                    coverageCompact: compact,
                    p0: (counts["P0"] as? Int) ?? 0,
                    p1: (counts["P1"] as? Int) ?? 0,
                    p2: (counts["P2"] as? Int) ?? 0,
                    p3: (counts["P3"] as? Int) ?? 0
                )
            }
            let rawHistory = json["history"] as? [[String: Any]] ?? []
            let parsedHistory: [AspmHistoryPoint] = rawHistory.enumerated().map { idx, h in
                let repoScore = (h["risk_score"] as? Int) ?? 0
                let orgScore = h["org_risk_score"] as? Int
                let orgP0 = h["org_p0_count"] as? Int
                let orgP1 = h["org_p1_count"] as? Int
                let orgP2 = h["org_p2_count"] as? Int
                let orgP3 = h["org_p3_count"] as? Int
                let orgPct: Double? = (h["org_p01_pct"] as? Double)
                    ?? (h["org_p01_pct"] as? Int).map { Double($0) }
                return AspmHistoryPoint(
                    id: "\(idx)-\((h["timestamp"] as? String) ?? "")",
                    timestamp: (h["timestamp"] as? String) ?? "",
                    repo: (h["repo"] as? String) ?? "",
                    riskScore: orgScore ?? repoScore,
                    repoRiskScore: repoScore,
                    orgRiskScore: orgScore,
                    orgP0Count: orgP0,
                    orgP1Count: orgP1,
                    orgP2Count: orgP2,
                    orgP3Count: orgP3,
                    orgP01Pct: orgPct,
                    repoDelta: (h["repo_delta"] as? Int) ?? 0,
                    p0Count: (h["p0_count"] as? Int) ?? 0,
                    p1Count: (h["p1_count"] as? Int) ?? 0,
                    p2Count: (h["p2_count"] as? Int) ?? 0,
                    p3Count: (h["p3_count"] as? Int) ?? 0,
                    newCount: (h["new_since_prev"] as? Int) ?? 0,
                    resolvedCount: (h["resolved_since_prev"] as? Int) ?? 0,
                    recurring: h["recurring_count"] as? Int
                )
            }
            await MainActor.run {
                aspmRepos = parsed
                aspmHistory = parsedHistory
            }
        } catch {
            // Non-fatal dashboard enhancement
        }
    }

    private func findingEngineGroup(for it: [String: Any]) -> String {
        let scanner = ((it["scanner"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let ruleId = ((it["rule_id"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let title = ((it["title"] as? String) ?? "").lowercased()
        let cat = ((it["category"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let isMalware = (it["is_malware"] as? Bool) == true

        if scanner == "yara" || scanner == "ai-backdoor-audit" || isMalware
            || ruleId.contains("yara")
            || ["trojan-source-bidi-override", "invisible-unicode-tag-smuggling", "zero-width-obfuscation", "ai-rules-file-backdoor"].contains(ruleId)
            || title.contains("[yara]") || title.contains("隠し文字") || title.contains("バックドア") || title.contains("trojan source") {
            if title.contains("マルウェアパッケージ") || title.contains("mal-") || ruleId.contains("mal-") {
                return "sca"
            }
            return "malware"
        }
        if ["gitleaks", "gitleaks-git", "trufflehog", "secret-scan"].contains(scanner)
            || cat == "secrets"
            || title.contains("シークレット") || title.contains("gitleaks") || title.contains("trufflehog")
            || title.contains("環境設定ファイルコミット") || title.contains("exposed credential") {
            return "secrets"
        }
        if ["osv", "osv-deps", "trivy-vuln", "trivy-license", "deps", "eol"].contains(scanner)
            || (scanner == "trivy" && cat != "iac" && cat != "misconfig")
            || title.contains("[osv") || title.contains("依存関係") || title.contains("ライセンス")
            || title.contains("cve-") || title.contains("ghsa-") || title.contains("mal-") || title.contains("eol") {
            return "sca"
        }
        return "sast"
    }

    private func openDrilldown(tier: String?, diagramId: String? = nil, engineGroup: String? = nil, title: String) {
        drilldownSubTierFilter = "ALL"
        drilldownCauseFilter = "ALL"
        expandedDrilldownItemIDs = []
        drilldownFilter = DashboardDrilldownFilter(tier: tier, title: title)
        loadingDrilldown = true
        drilldownItems = []
        Task {
            defer { Task { @MainActor in loadingDrilldown = false } }
            guard let state = try? await requestJSON("/api/state"),
                  let diagrams = state["diagrams"] as? [[String: Any]] else { return }
            var collected: [(item: DrilldownFindingItem, kevRank: Int, confRank: Int, sevRank: Int, epss: Double)] = []
            for d in diagrams {
                if (d["is_root"] as? Bool) == true { continue }
                let did = (d["id"] as? String) ?? ""
                if let targetDiagramId = diagramId, did != targetDiagramId { continue }
                let repoName = (d["repo"] as? String) ?? (d["github_url"] as? String) ?? "Repository"
                let cr = d["coderabbit"] as? [String: Any]
                let actions = cr?["action_items"] as? [[String: Any]] ?? []
                var seen = Set<String>()
                for it in actions {
                    if (it["suppressed"] as? Bool) == true { continue }
                    if let targetEngine = engineGroup, findingEngineGroup(for: it) != targetEngine { continue }
                    let t = ((it["priority_tier"] as? String) ?? "P2").uppercased()
                    if let filterTier = tier {
                        if filterTier == "HIGH_CRIT" {
                            if t != "P0" && t != "P1" { continue }
                        } else if filterTier == "P2_P3" {
                            if t != "P2" && t != "P3" { continue }
                        } else if t != filterTier {
                            continue
                        }
                    }
                    let titleStr = (it["title"] as? String) ?? ""
                    let fileStr = ((it["file"] as? String) ?? "").components(separatedBy: " (Target:").first ?? ""
                    let key = "\(did)|\(titleStr)|\(fileStr)"
                    if seen.contains(key) { continue }
                    seen.insert(key)
                    let kRank = (it["in_cisa_kev"] as? Bool) == true ? 0 : 1
                    let cRank: Int = {
                        switch ((it["confidence"] as? String) ?? "medium").lowercased() {
                        case "high": return 0
                        case "medium": return 1
                        default: return 2
                        }
                    }()
                    let sRank: Int = {
                        switch ((it["severity"] as? String) ?? "medium").lowercased() {
                        case "critical": return 0
                        case "high": return 1
                        case "medium": return 2
                        default: return 3
                        }
                    }()
                    let epssVal = (it["epss_score"] as? Double) ?? 0.0
                    let repoTimestamp = (d["analyzed_at"] as? String) ?? (d["updatedAt"] as? String) ?? ""
                    let detAt = (it["detected_at"] as? String) ?? (it["first_seen"] as? String) ?? repoTimestamp
                    let isNewFlag = (it["is_new"] as? Bool) ?? false
                    let finding = DrilldownFindingItem(
                        id: key,
                        diagramId: did,
                        repoName: repoName,
                        tier: t,
                        title: titleStr,
                        file: fileStr,
                        reason: (it["priority_reason"] as? String) ?? "",
                        fingerprint: (it["fingerprint"] as? String) ?? "",
                        description: (it["desc"] as? String) ?? (it["description"] as? String) ?? "",
                        fixCommand: (it["fix_cmd"] as? String) ?? (it["fix_command"] as? String) ?? "",
                        detectedAt: detAt,
                        isNew: isNewFlag,
                        originalPriority: (it["original_priority"] as? String) ?? "",
                        verificationStatus: (it["verification_status"] as? String) ?? "",
                        verificationEvidence: (it["verification_evidence"] as? [String]) ?? [],
                        nextVerificationStep: (it["next_verification_step"] as? String) ?? "",
                        reachabilityStatus: (it["reachability_status"] as? String) ?? "",
                        owaspId: (it["owasp_id"] as? String) ?? "",
                        owaspLabel: (english ? (it["owasp_label_en"] as? String) : (it["owasp_label_ja"] as? String)) ?? (it["owasp_label_ja"] as? String) ?? "",
                        owaspVersion: (it["owasp_version"] as? String) ?? owaspActiveVersion,
                        verifiabilityStatus: (it["verifiability_status"] as? String) ?? "verifiable",
                        verifiabilityReason: (english ? (it["verifiability_reason_en"] as? String) : (it["verifiability_reason_ja"] as? String)) ?? (it["verifiability_reason_ja"] as? String) ?? "",
                        verifiabilityUnblock: (english ? (it["verifiability_unblock_en"] as? String) : (it["verifiability_unblock_ja"] as? String)) ?? (it["verifiability_unblock_ja"] as? String) ?? "",
                        verificationState: (it["verification_state"] as? String) ?? "",
                        recoveryKind: (it["recovery_kind"] as? String) ?? "",
                        recoveryTool: (it["recovery_tool"] as? String) ?? "",
                        recoveryRoute: (it["recovery_route"] as? String) ?? "",
                        repoUrl: (d["url"] as? String) ?? ""
                    )
                    collected.append((finding, kRank, cRank, sRank, epssVal))
                }
            }
            let rank: (String) -> Int = { t in
                switch t {
                case "P0": return 0
                case "P1": return 1
                case "P2": return 2
                default: return 3
                }
            }
            collected.sort {
                (rank($0.item.tier), $0.kevRank, $0.confRank, $0.sevRank, -$0.epss, "\($0.item.repoName)|\($0.item.file)|\($0.item.title)")
                    < (rank($1.item.tier), $1.kevRank, $1.confRank, $1.sevRank, -$1.epss, "\($1.item.repoName)|\($1.item.file)|\($1.item.title)")
            }
            var tierCounters: [String: Int] = [:]
            let indexed: [DrilldownFindingItem] = collected.map { entry in
                var item = entry.item
                let nextIdx = (tierCounters[item.tier] ?? 0) + 1
                tierCounters[item.tier] = nextIdx
                item.indexCode = String(format: "%@-%02d", item.tier, nextIdx)
                return item
            }
            let initialGroups = groupedDrilldownItems(indexed)
            await MainActor.run {
                drilldownItems = indexed
                expandedDrilldownGroups = Set(initialGroups.prefix(8).map(\.id))
                drilldownCopyNotice = nil
            }
        }
    }

    private func jumpToThreatFinding(diagramId: String, ref: ThreatFeedFindingRef) {
        guard !diagramId.isEmpty else { return }
        repoAuditReturnToDashboard = true
        coordinator.page = .audit
        selection = ["repo:\(diagramId)"]
        let payloadStr = (try? JSONSerialization.data(withJSONObject: [
            "fingerprint": ref.fingerprint,
            "title": ref.title,
            "file": ref.file
        ])).flatMap { String(data: $0, encoding: .utf8) } ?? ref.fingerprint
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.18) {
            coordinator.send("focus-finding", value: payloadStr)
        }
    }

    private func openDrilldownFinding(_ item: DrilldownFindingItem) {
        let targetId = item.diagramId
        let payloadStr = (try? JSONSerialization.data(withJSONObject: [
            "fingerprint": item.fingerprint,
            "title": item.title,
            "file": item.file
        ])).flatMap { String(data: $0, encoding: .utf8) } ?? item.fingerprint
        drilldownFilter = nil
        if !targetId.isEmpty {
            selection = ["repo:\(targetId)"]
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.18) {
                coordinator.send("focus-finding", value: payloadStr)
            }
        }
    }

    private func normalizedFindingGroupTitle(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.contains("[シークレット設定ファイル漏洩]") {
            return "🚨 [シークレット設定ファイル漏洩] 認証情報を含む設定ファイルのコミット"
        }
        // Strip trailing file:line or filename in parentheses, e.g. " (config.ts:6)" or " (waiphyo-account.csv:5)"
        if let range = s.range(of: #"\s*\([^()]*:\d+\)$"#, options: .regularExpression) {
            s.removeSubrange(range)
        } else if let range = s.range(of: #"\s*\([^()]*\.(ts|tsx|js|jsx|json|csv|py|yml|yaml|env|lock|md|sh|swift|go|rb|php|java|kt|rs)\)$"#, options: [.regularExpression, .caseInsensitive]) {
            s.removeSubrange(range)
        }
        return s.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func groupedDrilldownItems(_ items: [DrilldownFindingItem]) -> [DrilldownFindingGroup] {
        var order: [String] = []
        var buckets: [String: [DrilldownFindingItem]] = [:]
        var titles: [String: String] = [:]
        var tiers: [String: String] = [:]

        for item in items {
            let groupTitle = normalizedFindingGroupTitle(item.title)
            let key = "\(item.tier)|\(groupTitle.lowercased())"
            if buckets[key] == nil {
                order.append(key)
                buckets[key] = []
                titles[key] = groupTitle
                tiers[key] = item.tier
            }
            buckets[key]?.append(item)
        }

        let rank: (String) -> Int = { t in
            switch t {
            case "P0": return 0
            case "P1": return 1
            case "P2": return 2
            default: return 3
            }
        }

        return order.compactMap { key in
            guard let groupItems = buckets[key], !groupItems.isEmpty else { return nil }
            return DrilldownFindingGroup(
                id: key,
                tier: tiers[key] ?? "P2",
                title: titles[key] ?? groupItems[0].title,
                items: groupItems
            )
        }.sorted { lhs, rhs in
            let r1 = rank(lhs.tier), r2 = rank(rhs.tier)
            if r1 != r2 { return r1 < r2 }
            return lhs.items.count > rhs.items.count
        }
    }

    private func remediationChecklist(for group: DrilldownFindingGroup, isEnglish: Bool) -> [String] {
        let lowTitle = group.title.lowercased()
        let hasWorkflow = group.items.contains { $0.file.lowercased().contains(".github/workflows") }
        let hasDep = group.items.contains {
            let f = $0.file.lowercased()
            return f.contains("package.json") || f.contains("package-lock.json") || f.contains("yarn.lock")
                || f.contains("requirements.txt") || f.contains("go.mod") || f.contains("pnpm-lock")
        }
        let hasIaC = group.items.contains {
            let f = $0.file.lowercased()
            return f.contains(".tf") || f.contains("dockerfile") || f.contains("cloudformation")
        }

        if lowTitle.contains("隠し文字") || lowTitle.contains("trojan source") || lowTitle.contains("bidi")
            || lowTitle.contains("unicode tags") || lowTitle.contains("aiルール") || lowTitle.contains("ai ルール") {
            return isEnglish
                ? [
                    "Inspect the raw characters/hex bytes on the flagged line and verify whether the invisible or BiDi control characters were intentionally added.",
                    "Remove any hidden instructions or BiDi override characters immediately (or replace with explicit ASCII `\\uXXXX` escape sequences if required for unit tests).",
                    "Review the commit history and author for this change to confirm no supply-chain or prompt-injection tampering occurred."
                ]
                : [
                    "該当行の生の文字・バイト列を確認し、不可視文字や BiDi 制御文字が意図せず混入していないか精査してください。",
                    "不正な隠し指示や BiDi 制御文字は即座に除去してください（テスト用データの場合は `\\u2066` のような ASCII エスケープ表記へ置換してください）。",
                    "該当コミットの差分・作成者を確認し、改ざんやプロンプトインジェクションの痕跡がないか点検してください。"
                ]
        }
        if lowTitle.contains("[yara]") || lowTitle.contains("マルウェア") || lowTitle.contains("malware") || lowTitle.contains("mal-") {
            return isEnglish
                ? [
                    "Quarantine or remove the flagged malicious file / package immediately and verify whether it was executed in CI or production.",
                    "Audit recent git commits, build artifacts, and runtime logs for signs of unauthorized access or exfiltration.",
                    "If confirmed as a false positive (e.g., security test fixture), document the justification or exclude the test fixture path."
                ]
                : [
                    "検出されたファイル／パッケージを即座に隔離・削除し、CI や本番環境で実行されていないか確認してください。",
                    "直近の Git コミット履歴・ビルド成果物・実行ログを確認し、不正アクセスや情報流出の痕跡がないか調査してください。",
                    "セキュリティテスト用の検体等で誤検知と確認できた場合は、その旨を記録しテストフィクスチャを整理してください。"
                ]
        }
        if group.tier != "P0" && (hasDep || lowTitle.contains("osv") || lowTitle.contains("依存関係")) {
            return isEnglish
                ? [
                    "Upgrade the affected package(s) to the fixed version(s) and regenerate the lockfile.",
                    "Run build and regression tests to confirm there are no breaking changes."
                ]
                : [
                    "対象パッケージを修正済みバージョンへ更新し、ロックファイルを再生成してください。",
                    "ビルドおよびテストを実行し、既存機能に破壊的変更がないことを確認してください。"
                ]
        }
        if group.tier == "P0" || lowTitle.contains("secret") || lowTitle.contains("シークレット")
            || lowTitle.contains("gitleaks") || lowTitle.contains("trufflehog") || lowTitle.contains("credential") {
            return isEnglish
                ? [
                    "Revoke / rotate the exposed key, password, or private key immediately on the provider side (e.g., AWS IAM, OpenAI, DB, SSH/TLS) and review audit logs / CloudTrail for unauthorized access.",
                    "Move credentials to environment variables or a secret manager (AWS Secrets Manager / Vault / GitHub Secrets) — never hardcode them in source or frontend bundles.",
                    "Remove committed credential files (`git rm --cached` + `.gitignore`) and purge them from Git history if needed (`git filter-repo` / BFG)."
                ]
                : [
                    "コード修正より先に、プロバイダ側（AWS IAM / OpenAI / DB / SSH 等）で該当キー・パスワード・秘密鍵を即時無効化・ローテーションし、不正利用履歴（CloudTrail・監査ログ等）を確認してください。",
                    "認証情報はソースコードやフロントエンドに直書きせず、環境変数またはシークレットマネージャー（AWS Secrets Manager / Vault / GitHub Secrets 等）へ移行してください。",
                    "誤コミットされたファイルは `git rm --cached`＋`.gitignore` 追加のうえ、必要に応じ Git 履歴からも削除（`git filter-repo` 等）してください。"
                ]
        }
        if lowTitle.contains("dangerouslysetinnerhtml") || lowTitle.contains("xss") {
            return isEnglish
                ? [
                    "For dynamic HTML (blog posts, CMS/API/DB content), sanitize with `isomorphic-dompurify` (`DOMPurify.sanitize(html)`) before passing to `dangerouslySetInnerHTML`.",
                    "For JSON-LD `<script type=\"application/ld+json\">`, escape `<` via `JSON.stringify(data).replace(/</g, '\\\\u003c')`.",
                    "For static or localized strings, prefer standard React JSX rendering instead of `dangerouslySetInnerHTML`."
                ]
                : [
                    "ブログ・CMS・API/DB 由来の動的 HTML には `isomorphic-dompurify` を導入し、`DOMPurify.sanitize(html)` を通してから `dangerouslySetInnerHTML` に渡してください。",
                    "SEO 用の JSON-LD（`<script type=\"application/ld+json\">`）は `JSON.stringify(data).replace(/</g, '\\\\u003c')` でタグ抜けを防いでください。",
                    "リポジトリ内の固定文言・翻訳テキストは、可能な限り `dangerouslySetInnerHTML` を使わず通常の React JSX で描画してください。"
                ]
        }
        if lowTitle.contains("artipacked") {
            return isEnglish
                ? [
                    "Add `persist-credentials: false` to `actions/checkout` steps so `GITHUB_TOKEN` is not persisted inside `.git/config` or uploaded artifacts.",
                    "If a later step explicitly pushes commits or tags, keep credentials only on that specific step and verify CI still succeeds."
                ]
                : [
                    "`actions/checkout` ステップに `persist-credentials: false` を追加し、`.git/config` やアップロード成果物に `GITHUB_TOKEN` が残らないようにしてください。",
                    "後続ステップで git push / タグ作成が必要な箇所のみ認証を保持し、CI が正常動作することを確認してください。"
                ]
        }
        if lowTitle.contains("archived-uses") {
            return isEnglish
                ? [
                    "Replace the archived third-party GitHub Action with an actively maintained alternative (or official action) pinned to a full commit SHA.",
                    "Run the workflow to verify no behavior regressions."
                ]
                : [
                    "アーカイブ済みのサードパーティ GitHub Action を、現在メンテナンスされている代替 Action（または公式 Action）へ置き換え、可能ならフルコミット SHA で固定してください。",
                    "ワークフローを実行し、通知や検証処理に回帰がないことを確認してください。"
                ]
        }
        if lowTitle.contains("shellcheck") {
            return isEnglish
                ? [
                    "Quote shell variable expansions (`\"$VAR\"`) to prevent word splitting/globbing (SC2086), and remove or export unused shell variables (SC2034).",
                    "Verify the workflow script still runs cleanly with `actionlint` / `shellcheck`."
                ]
                : [
                    "シェルスクリプト内の変数展開をダブルクォート（`\"$VAR\"`）で囲んで単語分割・グロブ展開を防ぎ（SC2086）、未使用変数を整理（SC2034）してください。",
                    "修正後に `actionlint` / `shellcheck` またはワークフロー実行で問題がないことを確認してください。"
                ]
        }
        if hasWorkflow || lowTitle.contains("zizmor") || lowTitle.contains("github actions") {
            return isEnglish
                ? [
                    "Avoid direct `${{ ... }}` interpolation of untrusted inputs (e.g., `github.head_ref`, PR title/body) inside `run:` or `github-script`; pass them via step `env:` instead.",
                    "Apply least-privilege `permissions:` and pin third-party actions to full commit SHAs where applicable."
                ]
                : [
                    "`${{ github.head_ref }}` 等の外部入力を `run:` / `github-script` 内に直接展開せず、ステップの `env:` 経由で参照するよう修正してください。",
                    "必要に応じて `permissions:` の最小権限化およびサードパーティ Action のコミット SHA 固定を行ってください。"
                ]
        }
        if hasIaC || lowTitle.contains("hadolint") || lowTitle.contains("trivy") {
            return isEnglish
                ? [
                    "Harden Terraform / CloudFormation / Dockerfile settings (least-privilege ingress/egress, encryption enabled, non-root user, pinned tags).",
                    "Verify changes with `terraform plan` or container build before deploying."
                ]
                : [
                    "Terraform / CloudFormation / Dockerfile の設定を強化（最小権限化・暗号化有効化・非 root 実行・イメージタグ固定など）してください。",
                    "デプロイ前に `terraform plan` やコンテナビルドで動作確認を行ってください。"
                ]
        }
        return isEnglish
            ? ["Review each location below, apply the recommended fix, and verify with automated tests."]
            : ["下記の対象箇所を確認して修正を適用し、テストで動作に影響がないことを確認してください。"]
    }

    private func refreshThreatFeed(force: Bool) async {
        guard backend.isReady, !loadingThreatFeed else { return }
        await MainActor.run { loadingThreatFeed = true }
        defer { Task { @MainActor in loadingThreatFeed = false } }
        do {
            let path = force ? "/api/threat-feed?force=1" : "/api/threat-feed"
            let json = try await requestJSON(path)
            let rawItems = json["items"] as? [[String: Any]] ?? []
            let parsed: [ThreatFeedItem] = rawItems.enumerated().map { idx, d in
                let rawRepos = d["matched_repos"] as? [[String: Any]] ?? []
                let repos: [ThreatFeedRepoMatch] = rawRepos.map { mr in
                    let rawRefs = mr["finding_refs"] as? [[String: Any]] ?? []
                    let refs: [ThreatFeedFindingRef] = rawRefs.map { rf in
                        ThreatFeedFindingRef(
                            indexCode: (rf["index_code"] as? String) ?? "",
                            tier: (rf["tier"] as? String) ?? "P1",
                            fingerprint: (rf["fingerprint"] as? String) ?? "",
                            title: (rf["title"] as? String) ?? "",
                            file: (rf["file"] as? String) ?? ""
                        )
                    }
                    return ThreatFeedRepoMatch(
                        diagramId: (mr["diagram_id"] as? String) ?? "",
                        repo: (mr["repo"] as? String) ?? "",
                        confirmedCve: (mr["confirmed_cve"] as? Bool) ?? false,
                        evidence: (mr["evidence"] as? String) ?? "",
                        findingRefs: refs
                    )
                }
                return ThreatFeedItem(
                    id: "\(idx)-\((d["cve"] as? String) ?? "")",
                    cve: (d["cve"] as? String) ?? "",
                    source: (d["source"] as? String) ?? "Feed",
                    product: (d["product"] as? String) ?? "",
                    title: (d["title"] as? String) ?? "",
                    published: (d["published"] as? String) ?? "",
                    url: (d["url"] as? String) ?? "",
                    matchStatus: (d["match_status"] as? String) ?? "not_affected",
                    priorityTier: ((d["priority_tier"] as? String) ?? "P1").uppercased(),
                    matchedRepos: repos
                )
            }
            let stackDict = json["stack_inventory"] as? [String: Int] ?? [:]
            let stackStr = stackDict.sorted { $0.value > $1.value }.prefix(6).map { "\($0.key)(\($0.value))" }.joined(separator: " · ")
            let rawStackRepos = json["stack_repos"] as? [String: [[String: Any]]] ?? [:]
            let parsedStacks: [(name: String, repos: [(id: String, repo: String)])] = stackDict
                .sorted { $0.value > $1.value }
                .prefix(8)
                .map { key, _ in
                    let items = (rawStackRepos[key] ?? []).compactMap { entry -> (id: String, repo: String)? in
                        let r = (entry["repo"] as? String) ?? ""
                        let i = (entry["id"] as? String) ?? ""
                        return r.isEmpty ? nil : (id: i, repo: r)
                    }
                    return (name: key, repos: items)
                }
            var sourceWarnings: [String] = []
            if let sources = json["sources"] as? [String: [String: Any]] {
                if let kev = sources["cisa_kev"], (kev["ok"] as? Bool) == false {
                    sourceWarnings.append("CISA KEV")
                }
                if let ghsa = sources["ghsa_critical"], (ghsa["ok"] as? Bool) == false {
                    sourceWarnings.append("GHSA Critical")
                }
            }
            let freshness = json["db_freshness"] as? [String: Any] ?? [:]
            let osvAt = (freshness["osv_epss_at"] as? String) ?? ""
            let feedAt = (freshness["threat_feed_at"] as? String) ?? ""
            let feedCached = (freshness["threat_feed_cached"] as? Bool) ?? false
            let trivyAt = (freshness["trivy_db_at"] as? String) ?? ""
            await MainActor.run {
                threatFeedItems = parsed
                threatFeedMatchedCount = (json["matched_count"] as? Int) ?? 0
                threatFeedUnaffectedCount = (json["unaffected_count"] as? Int) ?? 0
                threatFeedScannedRepos = (json["scanned_repos"] as? Int) ?? 0
                threatFeedFetchedAt = (json["fetched_at"] as? String) ?? ""
                threatFeedStackSummary = stackStr
                threatFeedStacks = parsedStacks
                threatFeedSourceWarnings = sourceWarnings
                vulnDbOsvEpssAt = osvAt
                vulnDbFeedAt = feedAt
                vulnDbFeedCached = feedCached
                vulnDbTrivyAt = trivyAt
            }
        } catch {
            // Non-fatal dashboard enhancement
        }
    }

    private func activeEnginesGrid() -> some View {
        func toolVer(_ names: [String]) -> (active: Bool, text: String) {
            var parts: [String] = []
            for n in names {
                if let v = engineToolVersions[n], !v.isEmpty {
                    parts.append("\(n) \(v)")
                }
            }
            return (!parts.isEmpty, parts.isEmpty ? (english ? "Built-in engine" : "内蔵エンジン稼働中") : parts.joined(separator: " · "))
        }
        let scaTools = toolVer(["trivy"])
        let yaraTools = toolVer(["yara"])
        let secretTools = toolVer(["gitleaks", "trufflehog"])
        let sastCiTools = toolVer(["semgrep", "checkov", "ruff", "hadolint", "zizmor", "actionlint"])
        let nucleiTools = toolVer(["nuclei"])
        let codeqlTools = toolVer(["codeql"])

        return LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
            liveEngineCard(
                id: "sca",
                title: english ? "Dependencies, EOL & Supply Chain (OSV + Trivy)" : "依存関係・EOL・サプライチェーン（OSV + Trivy）",
                active: true,
                statusText: "\(scaTools.text) · endoflife.date",
                freshnessText: !vulnDbTrivyAt.isEmpty
                    ? "Trivy: \(vulnDbTrivyAt)\(engineEolDbAt.isEmpty ? "" : " · EOL: \(engineEolDbAt)")"
                    : (english ? "Live OSV / EPSS / EOL lookup" : "OSV / EPSS / endoflife.date 照合"),
                summary: english
                    ? "CVEs (KEV/EPSS), MAL-* packages, official endoflife.date EOL runtimes, preinstall/postinstall hooks & CycloneDX SBOM."
                    : "既知 CVE（KEV/EPSS）・悪性パッケージ（MAL-*）・endoflife.date 公式 EOL・postinstall フック監視・SBOM 出力。",
                symbol: "shippingbox.fill",
                tint: SemanticColors.tierColor("P1"),
                tierCounts: engineFindingCounts["sca"],
                helpBullets: english
                    ? [
                        "Targets: package.json / lockfiles, requirements.txt, pyproject.toml, go.mod, Dockerfile, docker-compose.",
                        "Checks: Known CVEs weighted by CISA KEV & EPSS, OpenSSF MAL-* malicious packages, official endoflife.date EOL timelines, package.json preinstall/postinstall supply-chain hooks, and copyleft licenses.",
                        "Also generates CycloneDX SBOM for compliance & audit reporting."
                    ]
                    : [
                        "対象ファイル：package.json / 各種 lockfile・requirements.txt・pyproject.toml・go.mod・Dockerfile・docker-compose",
                        "検査内容：既知 CVE（CISA KEV / EPSS 加重）、悪性パッケージ（MAL-*）、endoflife.date 公式 EOL 判定、package.json の preinstall/postinstall 不正フック監視、コピーレフト違反",
                        "監査提出用の CycloneDX SBOM 出力にも対応しています。"
                    ],
                helpPrivacy: english
                    ? "Privacy: Only package/runtime names & versions are queried (OSV.dev / endoflife.date); source code is never sent."
                    : "通信：パッケージ・ランタイム名とバージョンのみ照合（ソースコード本文は送信しません）。",
                actionLabel: english ? "Update DB" : "DB更新",
                actionBusy: updatingAuditTarget == "trivy" || updatingAuditTarget == "all",
                onOpen: {
                    openDrilldown(
                        tier: nil,
                        engineGroup: "sca",
                        title: english ? "Dependencies & Supply Chain Findings (OSV + Trivy + EOL)" : "依存関係・EOL・サプライチェーン検出一覧"
                    )
                },
                onOpenTier: { tier in
                    openDrilldown(
                        tier: tier,
                        engineGroup: "sca",
                        title: english ? "Dependencies & Supply Chain — \(tier)" : "依存関係・EOL・サプライチェーン — \(tier)"
                    )
                }
            ) {
                Task { await updateAuditEngine(target: "trivy") }
            }

            liveEngineCard(
                id: "malware",
                title: english ? "Local Malware & AI Backdoor (YARA + Hooks)" : "ローカルマルウェア・AI バックドア検知（YARA）",
                active: true,
                statusText: yaraTools.active ? "\(yaraTools.text) · \(engineYaraRuleCount)ルール" : (english ? "Built-in Unicode/AI Backdoor" : "内蔵スキャナ稼働中"),
                freshnessText: !engineYaraUpdatedAt.isEmpty
                    ? (english ? "Rules updated: \(engineYaraUpdatedAt)" : "ルール更新: \(engineYaraUpdatedAt) · 外部送信ゼロ")
                    : (english ? "100% offline · 0 data sent" : "完全ローカル（外部送信ゼロ）"),
                summary: english
                    ? "YARA rules (WebShell, miner, reverse shell, stealer), hidden BiDi/Unicode Tags, AI rules backdoors & malicious npm hooks (P0)."
                    : "YARA（WebShell・マイナー・リバースシェル・Stealer）、隠し Unicode、AI ルール汚染、悪性 npm フックを P0 検知。",
                symbol: "ant.fill",
                tint: SemanticColors.tierColor("P0"),
                tierCounts: engineFindingCounts["malware"],
                helpBullets: english
                    ? [
                        "Targets: All source files, scripts, package.json install hooks, and AI rule files (.cursorrules, CLAUDE.md, AGENTS.md, SKILL.md).",
                        "Checks: Local YARA signatures (WebShell, crypto miners, reverse shells, info-stealers), Trojan Source BiDi overrides, invisible Unicode Tags, and curl|sh install hooks.",
                        "Rules can be refreshed anytime via 'Update Rules' (Neo23x0 signature-base)."
                    ]
                    : [
                        "対象ファイル：全ソースコード・スクリプト・package.json インストールフック・AI 設定（.cursorrules / CLAUDE.md / AGENTS.md / SKILL.md）",
                        "検査内容：YARA シグネチャ（WebShell・マイナー・リバースシェル・情報窃取）、Trojan Source（BiDi 制御文字）、不可視 Unicode Tags、悪性 curl|sh フック",
                        "「ルール更新」で公式コミュニティルール（signature-base）を取り込めます。"
                    ],
                helpPrivacy: english
                    ? "Privacy: 100% offline local scan — zero files or hashes ever leave your Mac."
                    : "通信：完全ローカル実行（ファイルやハッシュ値の外部送信は一切ありません）。",
                actionLabel: english ? "Update Rules" : "ルール更新",
                actionBusy: updatingAuditTarget == "yara" || updatingAuditTarget == "all",
                onOpen: {
                    openDrilldown(
                        tier: nil,
                        engineGroup: "malware",
                        title: english ? "Local Malware & AI Backdoor Findings (YARA)" : "ローカルマルウェア・AI バックドア検出一覧（YARA）"
                    )
                },
                onOpenTier: { tier in
                    openDrilldown(
                        tier: tier,
                        engineGroup: "malware",
                        title: english ? "Local Malware & AI Backdoor — \(tier)" : "ローカルマルウェア・AI バックドア — \(tier)"
                    )
                }
            ) {
                Task { await updateAuditEngine(target: "yara") }
            }

            liveEngineCard(
                id: "secrets",
                title: english ? "Secrets, Git History & Revocation" : "シークレット・Git 履歴＆失効確認",
                active: secretTools.active,
                statusText: secretTools.text,
                freshnessText: english ? "800+ rules · Public key filter ON" : "800+ ルール · 公開キー除外・API 失効確認",
                summary: english
                    ? "Masks HEAD & Git history leaks, checks commit history persistence, and verifies AWS/OpenAI/GitHub revocation."
                    : "HEAD＋過去履歴の鍵露出をマスク検出し、履歴残存の自動判定と AWS/OpenAI/GitHub 失効確認に対応。",
                symbol: "key.fill",
                tint: SemanticColors.role("actionText"),
                tierCounts: engineFindingCounts["secrets"],
                helpBullets: english
                    ? [
                        "Targets: Current HEAD files, full Git commit history, and committed .env / credential files.",
                        "Checks: Gitleaks + TruffleHog (800+ detectors) with automatic public-key filtering and secret masking.",
                        "Tracks whether removed keys still remain in Git history and supports opt-in live revocation checks (AWS / OpenAI / GitHub)."
                    ]
                    : [
                        "対象ファイル：最新コード（HEAD）・過去すべての Git コミット履歴・.env 系認証ファイル",
                        "検査内容：Gitleaks + TruffleHog（800+ ルール）による API キー・秘密鍵・トークンのマスク検知（公開キーは自動除外）",
                        "削除後の Git 履歴残存を自動判定し、AWS / OpenAI / GitHub の実失効確認にも対応します。"
                    ],
                helpPrivacy: english
                    ? "Privacy: Scanning is strictly local (no verification calls unless you explicitly click live revocation check)."
                    : "通信：検知スキャンは完全ローカル実行（失効確認ボタンを押したときのみ該当 API へ照会）。",
                actionLabel: english ? "Update Tools" : "ツール更新",
                actionBusy: updatingAuditTarget == "secrets" || updatingAuditTarget == "all",
                onOpen: {
                    openDrilldown(
                        tier: nil,
                        engineGroup: "secrets",
                        title: english ? "Secrets & Git History Findings (Gitleaks + TruffleHog)" : "シークレット・Git 履歴検出一覧（Gitleaks / TruffleHog）"
                    )
                },
                onOpenTier: { tier in
                    openDrilldown(
                        tier: tier,
                        engineGroup: "secrets",
                        title: english ? "Secrets & Git History — \(tier)" : "シークレット・Git 履歴 — \(tier)"
                    )
                }
            ) {
                Task { await updateAuditEngine(target: "secrets") }
            }

            liveEngineCard(
                id: "sast",
                title: english ? "SAST, IaC (Checkov) & GitHub Actions" : "コード・IaC (Checkov)・Actions 監査",
                active: sastCiTools.active,
                statusText: sastCiTools.text,
                freshnessText: {
                    let base = english ? "\(repositories.count) repos · ASPM gate" : "\(repositories.count) リポジトリ · ASPM ゲート評価"
                    let checkedShort = owaspCheckedAt.isEmpty ? "" : String(owaspCheckedAt.prefix(10)).replacingOccurrences(of: "-", with: "/")
                    let owaspPart: String = {
                        if owaspUpdateAvailable {
                            return english
                                ? "OWASP Top 10:\(owaspActiveVersion) (New \(owaspUpstreamVersion) available)"
                                : "OWASP Top 10:\(owaspActiveVersion)（新基準 \(owaspUpstreamVersion) 公開あり）"
                        }
                        if !checkedShort.isEmpty {
                            return english
                                ? "OWASP Top 10:\(owaspActiveVersion) (Checked: \(checkedShort))"
                                : "OWASP Top 10:\(owaspActiveVersion)（確認: \(checkedShort)）"
                        }
                        return "OWASP Top 10:\(owaspActiveVersion)"
                    }()
                    return "\(base) · \(owaspPart)"
                }(),
                summary: english
                    ? "Semgrep (SQLi/XSS), Checkov (Terraform/AWS/K8s IaC), Ruff, Hadolint, zizmor/actionlint & Risk Score."
                    : "Semgrep（SQLi/XSS）・Checkov（Terraform/AWS/K8s IaC）・Ruff・Hadolint・zizmor / actionlint で包括監査。",
                symbol: "magnifyingglass.circle.fill",
                tint: SemanticColors.tierColor("P2"),
                tierCounts: engineFindingCounts["sast"],
                helpBullets: english
                    ? [
                        "Targets: Application code (TS/JS/Python/Go), Terraform / CloudFormation / K8s, Dockerfiles, and .github/workflows/*.yml.",
                        "Checks: Semgrep (SQLi, context-aware XSS), Checkov (deep Terraform/AWS IAM/S3/RDS/K8s IaC policies), Ruff (Python SAST), Hadolint (Dockerfile), zizmor & actionlint (GitHub Actions).",
                        "Feeds directly into each repository's Risk Score (0–100) and BLOCK / WARN / PASS release gate."
                    ]
                    : [
                        "対象ファイル：アプリコード（TS/JS/Python/Go 等）・Terraform / CloudFormation / K8s・Dockerfile・.github/workflows/*.yml",
                        "検査内容：Semgrep（SQLi・文脈判定付き XSS）・Checkov（AWS IAM/S3/RDS/K8s の深い IaC 監査）・Ruff・Hadolint・zizmor / actionlint",
                        "検出結果は各リポジトリのリスクスコア（0–100）および BLOCK / WARN ゲートに反映されます。"
                    ],
                helpPrivacy: english
                    ? "Privacy: All static analyzers run locally with telemetry disabled (--metrics=off)."
                    : "通信：静的解析ツールはすべてローカル実行（Semgrep / Checkov のテレメトリも無効化済み）。",
                actionLabel: english ? "Update Tools" : "ツール更新",
                actionBusy: updatingAuditTarget == "sast" || updatingAuditTarget == "all",
                onOpen: {
                    openDrilldown(
                        tier: nil,
                        engineGroup: "sast",
                        title: english ? "SAST, IaC (Checkov) & GitHub Actions Findings" : "コード・IaC (Checkov)・Actions 検出一覧"
                    )
                },
                onOpenTier: { tier in
                    openDrilldown(
                        tier: tier,
                        engineGroup: "sast",
                        title: english ? "SAST, IaC & Actions — \(tier)" : "コード・IaC・Actions 監査 — \(tier)"
                    )
                }
            ) {
                Task { await updateAuditEngine(target: "sast") }
            }

            liveEngineCard(
                id: "dast",
                title: english ? "External Surface DAST (Nuclei)" : "外形診断 DAST（Nuclei）",
                active: nucleiTools.active,
                statusText: nucleiTools.active ? nucleiTools.text : (english ? "Not installed" : "未インストール"),
                freshnessText: dastScanning
                    ? (english
                        ? "Scanning (\(min(dastJobCompleted + 1, max(1, dastJobTotal)))/\(max(1, dastJobTotal))) · ~\(formatDurationShort(dastJobEta)) left"
                        : "診断中 (\(min(dastJobCompleted + 1, max(1, dastJobTotal)))/\(max(1, dastJobTotal))) · 残り約 \(formatDurationShort(dastJobEta))")
                    : (dastScannedAt.isEmpty
                        ? (english ? "Saved URLs: \(dastTargetCount) · Not scanned yet" : "登録URL: \(dastTargetCount)件 · 未診断")
                        : (english ? "Scanned: \(dastScannedCount)/\(max(dastScannedCount, dastTargetCount)) URL(s) · Last: \(dastScannedAt)" : "診断済: \(dastScannedCount)/\(max(dastScannedCount, dastTargetCount)) URL · 最終: \(dastScannedAt)")),
                summary: english
                    ? "Probes saved authorized staging/production URLs for misconfigurations, exposed panels, SSL/TLS & security headers."
                    : "登録済みの自社ステージング／本番 URL に対し、SSL・セキュリティヘッダ・設定ミス・露出パネルを安全に一括外形診断（全リポジトリ解析時にも自動実行）。",
                symbol: "globe.badge.chevron.backward",
                tint: SemanticColors.role("infoText"),
                tierCounts: engineFindingCounts["dast"],
                helpBullets: english
                    ? [
                        "Target: Saved authorized staging or production URLs (https://...) that you own.",
                        "Checks: Non-destructive Nuclei templates (misconfig, exposure, ssl, headers — rate-limited to 20 req/s).",
                        "Also runs automatically in the background whenever you click 'Analyze All'."
                    ]
                    : [
                        "対象：登録した自社所有のステージング／本番 URL（https://...）※GitHub URL は対象外",
                        "検査内容：非破壊テンプレートのみ使用（misconfig / exposure / ssl / headers・秒間20リクエスト制限）",
                        "「全リポジトリを解析」を実行すると、登録済み URL も自動でバックグラウンド診断されます。"
                    ],
                helpPrivacy: english
                    ? "Safety: Runs ONLY against explicitly authorized saved URLs; localhost, link-local IPs & github.com are blocked."
                    : "安全設計：所有確認済みの登録 URL にのみ実行（localhost・内部IP・github.com 等は自動ブロック）。",
                actionLabel: english ? "Update Templates" : "テンプレート更新",
                actionBusy: updatingAuditTarget == "nuclei" || updatingAuditTarget == "all",
                customFooterLabel: dastScanning
                    ? (english ? "Scanning (\(min(dastJobCompleted + 1, max(1, dastJobTotal)))/\(max(1, dastJobTotal))) · View Progress →" : "診断中 (\(min(dastJobCompleted + 1, max(1, dastJobTotal)))/\(max(1, dastJobTotal))) · 進捗を見る →")
                    : (dastScannedAt.isEmpty ? (english ? "Register URLs & Scan →" : "URL を登録して診断 →") : nil),
                cleanLabel: english
                    ? "\(dastScannedCount) URL(s) scanned · 0 issues"
                    : "\(dastScannedCount)件のURL診断済・異常なし",
                rightFooterLabel: english
                    ? "Manage URLs (\(dastTargetCount))"
                    : "URL 登録・管理 (\(dastTargetCount)件)",
                onOpen: {
                    dastError = ""
                    showDastSheet = true
                    Task { await loadDastState() }
                },
                action: {
                    Task { await updateAuditEngine(target: "nuclei") }
                }
            )

            liveEngineCard(
                id: "codeql",
                title: english ? "Deep Cross-File SAST (CodeQL)" : "ディープ SAST（CodeQL）",
                active: codeqlTools.active,
                statusText: codeqlTools.active ? codeqlTools.text : (english ? "Installing / Not installed" : "準備中 / 未インストール"),
                freshnessText: codeqlScanning
                    ? (english
                        ? "Analyzing (\(min(codeqlJobCompleted + 1, max(1, codeqlJobTotal)))/\(max(1, codeqlJobTotal))) · ~\(formatDurationShort(codeqlJobEta)) left"
                        : "深掘り中 (\(min(codeqlJobCompleted + 1, max(1, codeqlJobTotal)))/\(max(1, codeqlJobTotal))) · 残り約 \(formatDurationShort(codeqlJobEta))")
                    : (codeqlScannedAt.isEmpty
                        ? (english ? "Multi-file taint & dataflow · Not run yet" : "ファイル横断データフロー追跡 · 未実行")
                        : (english ? "Scanned: \(codeqlScannedCount) repo(s) · Last: \(codeqlScannedAt)" : "深掘り済: \(codeqlScannedCount)リポジトリ · 最終: \(codeqlScannedAt)")),
                summary: english
                    ? "Compiles up to 5 selected or top P0/P1 repositories into CodeQL DBs to trace multi-file injection & auth bypass flows."
                    : "最大5件の選択リポジトリまたは P0/P1 重要リポジトリを CodeQL DB 化し、複数ファイル横断のデータフロー（SQLi・認証バイパス等）を深掘り解析。",
                symbol: "waveform.path.ecg.rectangle.fill",
                tint: SemanticColors.role("infoText"),
                tierCounts: engineFindingCounts["codeql"],
                helpBullets: english
                    ? [
                        "Targets: Pick up to 5 JS/TS, Python, or Go repositories — or batch scan top P0/P1 priority repos.",
                        "Checks: GitHub's official CodeQL semantic engine tracks untrusted inputs across files/functions from Source to Sink.",
                        "Works on private local repositories too — compiles locally with zero code upload."
                    ]
                    : [
                        "対象：最大5件までチェック選択したリポジトリ、または P0/P1 指摘のある重要リポジトリを一括深掘り",
                        "検査内容：GitHub 公式 CodeQL エンジンが、別ファイルの関数をまたぐ入力〜実行のデータフロー（Taint）を精密追跡",
                        "Private リポジトリでも完全ローカルで動作します（ソースコードの外部送信なし）。"
                    ],
                helpPrivacy: english
                    ? "Privacy: Runs 100% locally on your Mac using temporary CodeQL databases (auto-deleted after scan)."
                    : "通信：Mac 内のローカル一時 DB で完全ローカル実行（解析完了後に一時 DB を自動削除）。",
                customFooterLabel: codeqlScanning
                    ? (english ? "Analyzing (\(min(codeqlJobCompleted + 1, max(1, codeqlJobTotal)))/\(max(1, codeqlJobTotal))) · View Progress →" : "解析中 (\(min(codeqlJobCompleted + 1, max(1, codeqlJobTotal)))/\(max(1, codeqlJobTotal))) · 進捗を見る →")
                    : (codeqlScannedAt.isEmpty ? (english ? "Select Repos & Deep Scan →" : "リポジトリを選んで深掘り →") : nil),
                cleanLabel: english
                    ? "\(codeqlScannedCount) repo(s) deep-scanned · 0 issues"
                    : "\(codeqlScannedCount)件深掘り済・異常なし",
                rightFooterLabel: english ? "Select Repos (up to 5)" : "対象を選択・実行",
                onOpen: {
                    codeqlError = ""
                    showCodeqlSheet = true
                    Task { await loadCodeqlState() }
                }
            )
        }
    }

    private func liveEngineCard(
        id: String,
        title: String,
        active: Bool,
        statusText: String,
        freshnessText: String,
        summary: String,
        symbol: String,
        tint: Color,
        tierCounts: [String: Int]? = nil,
        helpBullets: [String] = [],
        helpPrivacy: String = "",
        actionLabel: String? = nil,
        actionBusy: Bool = false,
        customFooterLabel: String? = nil,
        cleanLabel: String? = nil,
        rightFooterLabel: String? = nil,
        onOpen: (() -> Void)? = nil,
        onOpenTier: ((String) -> Void)? = nil,
        action: (() -> Void)? = nil
    ) -> some View {
        let p0c = tierCounts?["P0"] ?? 0
        let p1c = tierCounts?["P1"] ?? 0
        let p2c = tierCounts?["P2"] ?? 0
        let p3c = tierCounts?["P3"] ?? 0
        let totalFound = p0c + p1c + p2c + p3c

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: symbol)
                    .uiFont(.subheadline)
                    .foregroundStyle(tint)
                Text(title)
                    .uiFont(.subheadline.weight(.semibold))
                    .lineLimit(1)
                if !helpBullets.isEmpty {
                    Button {
                        selectedEngineInfoId = (selectedEngineInfoId == id) ? nil : id
                    } label: {
                        Image(systemName: "questionmark.circle")
                            .uiFont(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help(english ? "What does this engine check?" : "このエンジンが何を調べているか表示")
                    .popover(
                        isPresented: Binding(
                            get: { selectedEngineInfoId == id },
                            set: { if !$0 && selectedEngineInfoId == id { selectedEngineInfoId = nil } }
                        ),
                        arrowEdge: .bottom
                    ) {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 6) {
                                Image(systemName: symbol)
                                    .foregroundStyle(tint)
                                Text(title)
                                    .uiFont(.caption.bold())
                            }
                            Divider()
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(Array(helpBullets.enumerated()), id: \.offset) { _, line in
                                    HStack(alignment: .top, spacing: 6) {
                                        Text("•")
                                            .uiFont(.caption.bold())
                                            .foregroundStyle(tint)
                                        Text(line)
                                            .uiFont(.caption)
                                            .foregroundStyle(.primary)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                            }
                            if !helpPrivacy.isEmpty {
                                Divider()
                                HStack(alignment: .top, spacing: 6) {
                                    Image(systemName: "lock.shield.fill")
                                        .uiFont(.caption2)
                                        .foregroundStyle(SemanticColors.role("successText"))
                                    Text(helpPrivacy)
                                        .uiFont(.caption2)
                                        .foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }
                        .padding(14)
                        .frame(width: 360)
                    }
                }
                Spacer(minLength: 4)
                HStack(spacing: 4) {
                    Circle()
                        .fill(active ? SemanticColors.role("successText") : SemanticColors.tierColor("P3"))
                        .frame(width: 6, height: 6)
                    Text(active ? (english ? "Active" : "稼働中") : (english ? "Standby" : "待機"))
                        .uiFont(.caption2.weight(.semibold))
                        .foregroundStyle(active ? SemanticColors.role("successText") : .secondary)
                }
                if let label = actionLabel, let action {
                    Button {
                        action()
                    } label: {
                        if actionBusy {
                            ProgressView().controlSize(.mini)
                        } else {
                            Text(label).foregroundStyle(.primary)
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .disabled(actionBusy || !backend.isReady)
                }
            }
            Button {
                onOpen?()
            } label: {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        Text(statusText)
                            .uiFont(.caption2.monospaced())
                            .foregroundStyle(.primary.opacity(0.85))
                            .lineLimit(1)
                        Text("·").foregroundStyle(.tertiary)
                        Text(freshnessText)
                            .uiFont(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Text(summary)
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            HStack(spacing: 6) {
                if let footer = customFooterLabel {
                    Button {
                        onOpen?()
                    } label: {
                        Text(footer)
                            .uiFont(.caption2.weight(.semibold))
                            .foregroundStyle(Color.accentColor)
                    }
                    .buttonStyle(.plain)
                } else if totalFound == 0 {
                    Label(cleanLabel ?? (english ? "0 findings (Clean)" : "0件（クリーン）"), systemImage: "checkmark.circle.fill")
                        .uiFont(.caption2.weight(.semibold))
                        .foregroundStyle(SemanticColors.role("successText"))
                } else {
                    ForEach([("P0", p0c), ("P1", p1c), ("P2", p2c), ("P3", p3c)], id: \.0) { tier, cnt in
                        if cnt > 0 {
                            let col = SemanticColors.tierColor(tier)
                            Button {
                                if let openTier = onOpenTier {
                                    openTier(tier)
                                } else {
                                    onOpen?()
                                }
                            } label: {
                                Text("\(tier): \(cnt)")
                                    .uiFont(.caption2.monospacedDigit().bold())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1.5)
                                    .background(col.opacity(0.16), in: Capsule())
                                    .foregroundStyle(col)
                            }
                            .buttonStyle(.plain)
                            .help(english ? "Show only \(tier) findings from this engine" : "このエンジンの \(tier) 指摘のみ表示")
                        }
                    }
                }
                Spacer()
                if let rightLabel = rightFooterLabel, onOpen != nil {
                    Button {
                        onOpen?()
                    } label: {
                        HStack(spacing: 3) {
                            Text(rightLabel)
                                .uiFont(.caption2.weight(.semibold))
                            Image(systemName: "chevron.right")
                                .uiFont(.caption2.weight(.semibold))
                        }
                        .foregroundStyle(Color.accentColor)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.14), in: Capsule())
                    }
                    .buttonStyle(.plain)
                } else if onOpen != nil && customFooterLabel == nil {
                    Button {
                        onOpen?()
                    } label: {
                        HStack(spacing: 2) {
                            Text(english ? "Inspect" : "内訳を見る")
                                .uiFont(.caption2)
                                .foregroundStyle(.tertiary)
                            Image(systemName: "chevron.right")
                                .uiFont(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.top, 2)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(.separator.opacity(0.45)))
    }

    private func formatDurationShort(_ seconds: Int) -> String {
        let s = max(0, seconds)
        if s >= 60 {
            let m = s / 60
            let rem = s % 60
            return english ? "\(m)m \(rem)s" : "\(m)分\(rem)秒"
        }
        return english ? "\(s)s" : "\(s)秒"
    }

    @ViewBuilder
    private func dastScanSheet() -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(
                    english ? "External Surface DAST (Nuclei)" : "外形診断 DAST（Nuclei）",
                    systemImage: "globe.badge.chevron.backward"
                )
                .uiFont(.headline)
                Spacer()
                if dastScanning {
                    Button {
                        showDastSheet = false
                    } label: {
                        Label(english ? "Run in Background" : "バックグラウンドで続行", systemImage: "arrow.down.right.and.arrow.up.left")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                Button(english ? "Close" : "閉じる") { showDastSheet = false }
                    .keyboardShortcut(.cancelAction)
            }
            Text(
                english
                    ? "Save your authorized staging/production URLs (not github.com), edit or delete them anytime, and run safe non-destructive Nuclei probes (20 req/s) in the background."
                    : "自社所有・診断許可済みの公開 Web URL（GitHub URL ではなくデプロイ先 URL）を登録・編集・削除でき、バックグラウンドで安全に外形診断します（1 URL あたり約 30〜60 秒）。"
            )
            .uiFont(.caption)
            .foregroundStyle(.secondary)

            HStack(spacing: 8) {
                TextField("https://staging.example.com", text: $dastUrlInput)
                    .textFieldStyle(.roundedBorder)
                Button {
                    Task { await addDastTarget() }
                } label: {
                    Label(english ? "Register URL" : "URL を登録", systemImage: "plus")
                }
                .buttonStyle(.bordered)
                .disabled(!dastAuthorized || dastUrlInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Button {
                    Task { await runDastScan(scanAll: false, specificUrl: dastUrlInput.trimmingCharacters(in: .whitespacesAndNewlines)) }
                } label: {
                    Label(english ? "Scan Now" : "すぐ診断", systemImage: "play.fill")
                }
                .buttonStyle(.bordered)
                .disabled(dastScanning || !dastAuthorized || dastUrlInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            Toggle(
                english
                    ? "I confirm this URL is owned by our organization or explicitly authorized for non-destructive security testing."
                    : "この URL は自社所有または診断許可済みであり、非破壊検査の実行権限があることを確認しました。",
                isOn: $dastAuthorized
            )
            .uiFont(.caption)

            if dastScanning {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        ProgressView().controlSize(.small)
                        Text(dastJobStage.isEmpty ? (english ? "Running Nuclei probes…" : "Nuclei 非破壊プローブ実行中…") : dastJobStage)
                            .uiFont(.caption.weight(.semibold))
                        Spacer()
                        Text(
                            english
                                ? "Elapsed \(formatDurationShort(dastJobElapsed)) · ~\(formatDurationShort(dastJobEta)) left"
                                : "経過 \(formatDurationShort(dastJobElapsed)) · 残り約 \(formatDurationShort(dastJobEta))"
                        )
                        .uiFont(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                    }
                    ProgressView(value: max(0.05, min(0.98, dastJobProgress)))
                        .progressViewStyle(.linear)
                    if !dastJobTarget.isEmpty {
                        HStack {
                            Text(dastJobTarget)
                                .uiFont(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            Text(english ? "You can close this window and keep working." : "この画面を閉じても裏で診断が続きます")
                                .uiFont(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                    }
                }
                .padding(10)
                .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.accentColor.opacity(0.3), lineWidth: 1))
            }

            // Saved authorized URLs list + inline edit / scan / delete + batch scan button
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text(english ? "Saved Authorized URLs (\(dastTargets.count))" : "登録済みの診断対象 URL（\(dastTargets.count)件）")
                        .uiFont(.caption.bold())
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        Task { await runDastScan(scanAll: true, specificUrl: nil) }
                    } label: {
                        if dastScanning {
                            HStack(spacing: 5) {
                                ProgressView().controlSize(.small)
                                Text(english ? "Scanning…" : "診断中…")
                            }
                        } else {
                            Label(
                                english ? "Batch Scan All (\(dastTargets.count))" : "登録URLを一括診断（\(dastTargets.count)件）",
                                systemImage: "bolt.shield.fill"
                            )
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(dastScanning || dastTargets.isEmpty)
                }

                if dastTargets.isEmpty {
                    Text(english ? "No URLs saved yet. Register a staging/production URL above." : "まだ URL が登録されていません。上の入力欄から公開 Web サイトの URL を登録してください。")
                        .uiFont(.caption2)
                        .foregroundStyle(.tertiary)
                        .padding(.vertical, 4)
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 5) {
                            ForEach(dastTargets, id: \.self) { target in
                                HStack(spacing: 8) {
                                    Image(systemName: "globe")
                                        .uiFont(.caption2)
                                        .foregroundStyle(.secondary)
                                    if dastEditingUrl == target {
                                        TextField("https://...", text: $dastEditDraft)
                                            .textFieldStyle(.roundedBorder)
                                            .uiFont(.caption.monospaced())
                                        Button(english ? "Save" : "保存") {
                                            Task { await saveEditedDastTarget(oldUrl: target, newUrl: dastEditDraft) }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.mini)
                                        .disabled(dastEditDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                        Button(english ? "Cancel" : "取消") {
                                            dastEditingUrl = nil
                                            dastEditDraft = ""
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    } else {
                                        Text(target)
                                            .uiFont(.caption.monospaced())
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                        Spacer()
                                        Button {
                                            Task { await runDastScan(scanAll: false, specificUrl: target, alreadyAuthorized: true) }
                                        } label: {
                                            Label(english ? "Scan" : "診断", systemImage: "play.fill")
                                                .uiFont(.caption2.weight(.semibold))
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                        .disabled(dastScanning)
                                        .help(english ? "Scan this URL now" : "この URL をすぐ診断")

                                        Button {
                                            dastEditingUrl = target
                                            dastEditDraft = target
                                        } label: {
                                            Image(systemName: "pencil")
                                                .uiFont(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                        .buttonStyle(.plain)
                                        .disabled(dastScanning)
                                        .help(english ? "Edit URL" : "URL を変更")

                                        Button {
                                            Task { await removeDastTarget(target) }
                                        } label: {
                                            Image(systemName: "trash")
                                                .uiFont(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                        .buttonStyle(.plain)
                                        .disabled(dastScanning)
                                        .help(english ? "Delete URL" : "URL を削除")
                                    }
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 5)
                                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 6))
                            }
                        }
                    }
                    .frame(maxHeight: 120)
                }
            }

            if !dastError.isEmpty {
                Text(dastError)
                    .uiFont(.caption)
                    .foregroundStyle(SemanticColors.role("dangerText"))
            }

            Divider()

            if dastResults.isEmpty && !dastScannedAt.isEmpty && dastError.isEmpty && !dastScanning {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.shield.fill")
                        .foregroundStyle(SemanticColors.role("successText"))
                    Text(english ? "0 medium/high/critical issues detected (\(dastScannedAt))." : "中〜重大レベルの外形不備は検出されませんでした（\(dastScannedAt)）。")
                        .uiFont(.caption.weight(.medium))
                }
                .padding(.vertical, 6)
            } else if !dastResults.isEmpty {
                Text(english ? "Findings (\(dastResults.count)) · \(dastScannedAt)" : "検出結果（\(dastResults.count)件）· \(dastScannedAt)")
                    .uiFont(.caption.bold())
                    .foregroundStyle(.secondary)
                List(Array(dastResults.enumerated()), id: \.offset) { _, item in
                    let tier = item["tier"] ?? ((item["severity"] ?? "") == "critical" ? "P0" : "P1")
                    let tierCol = SemanticColors.tierColor(tier)
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(tier)
                                .uiFont(.caption2.bold())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(tierCol.opacity(0.18), in: Capsule())
                                .foregroundStyle(tierCol)
                            Text((item["severity"] ?? "medium").uppercased())
                                .uiFont(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                            Text(item["name"] ?? "")
                                .uiFont(.caption.weight(.semibold))
                        }
                        if let m = item["matched_at"], !m.isEmpty {
                            Text(m).uiFont(.caption2.monospaced()).foregroundStyle(.secondary)
                        }
                        if let desc = item["description"], !desc.isEmpty {
                            Text(desc).uiFont(.caption2).foregroundStyle(.secondary).lineLimit(2)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(18)
        .frame(width: 740, height: 580)
    }

    private func parseDastFindings(_ raw: [[String: Any]]) -> [[String: String]] {
        raw.map { d in
            let sev = (d["severity"] as? String) ?? "medium"
            let fallbackTier = sev == "critical" ? "P0" : (sev == "high" ? "P1" : (sev == "medium" ? "P2" : "P3"))
            return [
                "name": (d["name"] as? String) ?? "",
                "severity": sev,
                "tier": (d["tier"] as? String) ?? fallbackTier,
                "matched_at": (d["matched_at"] as? String) ?? "",
                "description": (d["description"] as? String) ?? "",
            ]
        }
    }

    private func applyDastJob(_ job: [String: Any]?) {
        guard let job else { return }
        let running = (job["running"] as? Bool) ?? false
        dastScanning = running
        dastJobProgress = (job["progress"] as? Double) ?? 0
        dastJobElapsed = (job["elapsed_seconds"] as? Int) ?? 0
        dastJobEta = (job["eta_seconds"] as? Int) ?? 0
        dastJobCompleted = (job["completed"] as? Int) ?? 0
        dastJobTotal = (job["total"] as? Int) ?? 0
        dastJobTarget = (job["current_target"] as? String) ?? ""
        dastJobStage = (job["stage"] as? String) ?? ""
        if !running, let err = job["error"] as? String, !err.isEmpty {
            dastError = err
        }
    }

    private func loadDastState() async {
        guard backend.isReady else { return }
        do {
            let json = try await requestJSON("/api/dast/state")
            let targets = (json["targets"] as? [String]) ?? []
            let scanned = (json["last_scanned_at"] as? String) ?? ""
            let raw = (json["findings"] as? [[String: Any]]) ?? []
            let parsed = parseDastFindings(raw)
            let job = json["job"] as? [String: Any]
            let isRunning = (job?["running"] as? Bool) ?? false
            await MainActor.run {
                dastTargets = targets
                dastTargetCount = targets.count
                dastScannedAt = scanned
                dastResults = parsed
                applyDastJob(job)
            }
            if isRunning {
                Task { await pollDastJob() }
            }
        } catch {
            // non-fatal
        }
    }

    private func pollDastJob() async {
        while backend.isReady {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            do {
                let json = try await requestJSON("/api/dast/state")
                let targets = (json["targets"] as? [String]) ?? []
                let scanned = (json["last_scanned_at"] as? String) ?? ""
                let raw = (json["findings"] as? [[String: Any]]) ?? []
                let parsed = parseDastFindings(raw)
                let job = json["job"] as? [String: Any]
                let running = (job?["running"] as? Bool) ?? false
                await MainActor.run {
                    dastTargets = targets
                    dastTargetCount = targets.count
                    dastScannedAt = scanned
                    dastResults = parsed
                    applyDastJob(job)
                }
                if !running {
                    await refreshEngineStatus(force: false)
                    break
                }
            } catch {
                await MainActor.run { dastScanning = false }
                break
            }
        }
    }

    private func addDastTarget() async {
        guard backend.isReady else { return }
        let trimmed = dastUrlInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        await MainActor.run { dastError = "" }
        do {
            let json = try await requestJSON("/api/dast/targets", body: [
                "add_url": trimmed,
                "authorized": dastAuthorized,
            ])
            let ok = (json["ok"] as? Bool) ?? false
            let targets = (json["targets"] as? [String]) ?? dastTargets
            await MainActor.run {
                dastTargets = targets
                dastTargetCount = targets.count
                if ok {
                    dastUrlInput = ""
                } else {
                    dastError = (json["error"] as? String) ?? "URL の追加に失敗しました。"
                }
            }
            await refreshEngineStatus(force: false)
        } catch {
            await MainActor.run { dastError = error.localizedDescription }
        }
    }

    private func saveEditedDastTarget(oldUrl: String, newUrl: String) async {
        guard backend.isReady else { return }
        let trimmed = newUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        await MainActor.run { dastError = "" }
        do {
            let json = try await requestJSON("/api/dast/targets", body: [
                "old_url": oldUrl,
                "new_url": trimmed,
                "authorized": true,
            ])
            let ok = (json["ok"] as? Bool) ?? false
            let targets = (json["targets"] as? [String]) ?? dastTargets
            await MainActor.run {
                dastTargets = targets
                dastTargetCount = targets.count
                if ok {
                    dastEditingUrl = nil
                    dastEditDraft = ""
                } else {
                    dastError = (json["error"] as? String) ?? "URL の変更に失敗しました。"
                }
            }
            await refreshEngineStatus(force: false)
        } catch {
            await MainActor.run { dastError = error.localizedDescription }
        }
    }

    private func removeDastTarget(_ url: String) async {
        guard backend.isReady, !dastScanning else { return }
        await MainActor.run { dastError = "" }
        do {
            let json = try await requestJSON("/api/dast/targets", body: ["remove_url": url])
            let targets = (json["targets"] as? [String]) ?? []
            await MainActor.run {
                dastTargets = targets
                dastTargetCount = targets.count
                if dastEditingUrl == url {
                    dastEditingUrl = nil
                    dastEditDraft = ""
                }
            }
            await refreshEngineStatus(force: false)
        } catch {
            await MainActor.run { dastError = error.localizedDescription }
        }
    }

    private func runDastScan(scanAll: Bool, specificUrl: String?, alreadyAuthorized: Bool = false) async {
        guard backend.isReady, !dastScanning else { return }
        await MainActor.run {
            dastError = ""
        }
        do {
            let body: [String: Any] = scanAll
                ? ["scan_all": true, "authorized": true, "async": true]
                : [
                    "url": (specificUrl ?? dastUrlInput).trimmingCharacters(in: .whitespacesAndNewlines),
                    "authorized": alreadyAuthorized || dastAuthorized,
                    "scan_all": false,
                    "async": true,
                ]
            let json = try await requestJSON("/api/dast/scan", body: body)
            let ok = (json["ok"] as? Bool) ?? false
            if !ok {
                await MainActor.run { dastError = (json["error"] as? String) ?? "DAST scan failed." }
                return
            }
            let targets = (json["targets"] as? [String]) ?? dastTargets
            let job = json["job"] as? [String: Any]
            await MainActor.run {
                dastTargets = targets
                dastTargetCount = targets.count
                dastScanning = true
                applyDastJob(job)
            }
            Task { await pollDastJob() }
        } catch {
            await MainActor.run {
                dastScanning = false
                dastError = error.localizedDescription
            }
        }
    }

    @ViewBuilder
    private func codeqlScanSheet() -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(
                    english ? "Deep Cross-File SAST (CodeQL)" : "ディープ SAST（CodeQL 深掘り解析）",
                    systemImage: "waveform.path.ecg.rectangle.fill"
                )
                .uiFont(.headline)
                Spacer()
                if codeqlScanning {
                    Button {
                        showCodeqlSheet = false
                    } label: {
                        Label(english ? "Run in Background" : "バックグラウンドで続行", systemImage: "arrow.down.right.and.arrow.up.left")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                Button(english ? "Close" : "閉じる") { showCodeqlSheet = false }
                    .keyboardShortcut(.cancelAction)
            }
            Text(
                english
                    ? "Creates temporary local CodeQL databases to trace cross-file dataflows (SQLi, auth bypass, etc.). Works 100% locally in the background (~1–2 min/repo)."
                    : "ローカル一時 CodeQL DB を生成し、複数ファイルにまたがるデータフロー（SQLi・認証バイパス等）を深掘り解析します。Private リポジトリも完全ローカル・バックグラウンドで実行できます（1リポジトリ約1〜2分）。"
            )
            .uiFont(.caption)
            .foregroundStyle(.secondary)

            if codeqlScanning {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        ProgressView().controlSize(.small)
                        Text(codeqlJobStage.isEmpty ? (english ? "Analyzing with CodeQL…" : "CodeQL 深掘り解析中…") : codeqlJobStage)
                            .uiFont(.caption.weight(.semibold))
                        Spacer()
                        Text(
                            english
                                ? "Elapsed \(formatDurationShort(codeqlJobElapsed)) · ~\(formatDurationShort(codeqlJobEta)) left"
                                : "経過 \(formatDurationShort(codeqlJobElapsed)) · 残り約 \(formatDurationShort(codeqlJobEta))"
                        )
                        .uiFont(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                    }
                    ProgressView(value: max(0.05, min(0.98, codeqlJobProgress)))
                        .progressViewStyle(.linear)
                    if !codeqlJobTarget.isEmpty {
                        HStack {
                            Text(codeqlJobTarget)
                                .uiFont(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            Text(english ? "You can close this window and keep working." : "この画面を閉じても裏で解析が続きます")
                                .uiFont(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                    }
                }
                .padding(10)
                .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.accentColor.opacity(0.3), lineWidth: 1))
            }

            // Multi-select repository checklist (up to 5 repos) — sorted by risk with P0/P1 badges & search
            let sortedCodeqlRepos: [WorkspaceRepository] = repositories
                .filter { r in
                    let q = codeqlRepoSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    return q.isEmpty || r.name.lowercased().contains(q)
                }
                .sorted { lhs, rhs in
                    let la = aspmRepos.first(where: { $0.id == lhs.id || $0.repo == lhs.name })
                    let ra = aspmRepos.first(where: { $0.id == rhs.id || $0.repo == rhs.name })
                    let lP0 = la?.p0 ?? 0, rP0 = ra?.p0 ?? 0
                    if lP0 != rP0 { return lP0 > rP0 }
                    let lP1 = la?.p1 ?? 0, rP1 = ra?.p1 ?? 0
                    if lP1 != rP1 { return lP1 > rP1 }
                    let lRisk = la?.riskScore ?? 0, rRisk = ra?.riskScore ?? 0
                    if lRisk != rRisk { return lRisk > rRisk }
                    return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
                }

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Text(
                        english
                            ? "Select Repositories (up to 5): \(codeqlSelectedRepoIds.count) / 5"
                            : "深掘り対象を選択（最大5件）：\(codeqlSelectedRepoIds.count) / 5 件選択中"
                    )
                    .uiFont(.caption.bold())
                    .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        let top5 = repositories
                            .sorted { lhs, rhs in
                                let la = aspmRepos.first(where: { $0.id == lhs.id || $0.repo == lhs.name })
                                let ra = aspmRepos.first(where: { $0.id == rhs.id || $0.repo == rhs.name })
                                if (la?.p0 ?? 0) != (ra?.p0 ?? 0) { return (la?.p0 ?? 0) > (ra?.p0 ?? 0) }
                                if (la?.p1 ?? 0) != (ra?.p1 ?? 0) { return (la?.p1 ?? 0) > (ra?.p1 ?? 0) }
                                return (la?.riskScore ?? 0) > (ra?.riskScore ?? 0)
                            }
                            .prefix(5)
                            .map(\.id)
                        codeqlSelectedRepoIds = Array(top5)
                    } label: {
                        Label(
                            english ? "Auto-pick Top 5 P0/P1" : "P0/P1 上位5件を自動チェック",
                            systemImage: "sparkles"
                        )
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(codeqlScanning || repositories.isEmpty)

                    if !codeqlSelectedRepoIds.isEmpty {
                        Button(english ? "Clear" : "クリア") {
                            codeqlSelectedRepoIds = []
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(codeqlScanning)
                    }

                    Button {
                        Task { await runCodeqlScan(priorityOnly: false) }
                    } label: {
                        if codeqlScanning {
                            HStack(spacing: 5) {
                                ProgressView().controlSize(.small)
                                Text(english ? "Analyzing…" : "深掘り解析中…")
                            }
                        } else {
                            Label(
                                english ? "Deep Scan Selected (\(codeqlSelectedRepoIds.count))" : "選択した \(codeqlSelectedRepoIds.count) 件を深掘り解析",
                                systemImage: "play.fill"
                            )
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(codeqlScanning || codeqlSelectedRepoIds.isEmpty)
                }

                HStack(spacing: 8) {
                    TextField(english ? "Filter repositories by name…" : "リポジトリ名で絞り込み（全\(repositories.count)件）…", text: $codeqlRepoSearch)
                        .textFieldStyle(.roundedBorder)
                        .uiFont(.caption)
                    if !codeqlScannedRepos.isEmpty {
                        Text(
                            english
                                ? "Last: \(codeqlScannedRepos.count) repo(s)"
                                : "前回: \(codeqlScannedRepos.count)件"
                        )
                        .uiFont(.caption2)
                        .foregroundStyle(.secondary)
                    }
                }

                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        ForEach(sortedCodeqlRepos) { r in
                            let isSelected = codeqlSelectedRepoIds.contains(r.id)
                            let atLimit = !isSelected && codeqlSelectedRepoIds.count >= 5
                            let aspm = aspmRepos.first(where: { $0.id == r.id || $0.repo == r.name })
                            let p0 = aspm?.p0 ?? 0
                            let p1 = aspm?.p1 ?? 0
                            let risk = aspm?.riskScore ?? 0
                            Button {
                                if isSelected {
                                    codeqlSelectedRepoIds.removeAll { $0 == r.id }
                                } else if codeqlSelectedRepoIds.count < 5 {
                                    codeqlSelectedRepoIds.append(r.id)
                                }
                            } label: {
                                HStack(spacing: 8) {
                                    Image(systemName: isSelected ? "checkmark.square.fill" : "square")
                                        .uiFont(.caption)
                                        .foregroundStyle(isSelected ? Color.accentColor : .secondary)
                                    Text(r.name)
                                        .uiFont(.caption.monospaced())
                                        .foregroundStyle(atLimit ? .tertiary : .primary)
                                        .lineLimit(1)
                                    Spacer()
                                    if p0 > 0 {
                                        Text("P0: \(p0)")
                                            .uiFont(.caption2.monospacedDigit().bold())
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(SemanticColors.tierColor("P0").opacity(0.18), in: Capsule())
                                            .foregroundStyle(SemanticColors.tierColor("P0"))
                                    }
                                    if p1 > 0 {
                                        Text("P1: \(p1)")
                                            .uiFont(.caption2.monospacedDigit().bold())
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(SemanticColors.tierColor("P1").opacity(0.18), in: Capsule())
                                            .foregroundStyle(SemanticColors.tierColor("P1"))
                                    }
                                    Text("Risk \(risk)")
                                        .uiFont(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                        .frame(width: 48, alignment: .trailing)
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 5)
                                .background(
                                    isSelected ? Color.accentColor.opacity(0.12) : Color(nsColor: .controlBackgroundColor),
                                    in: RoundedRectangle(cornerRadius: 6)
                                )
                            }
                            .buttonStyle(.plain)
                            .disabled(codeqlScanning || atLimit)
                        }
                    }
                    .padding(6)
                }
                .scrollIndicators(.visible)
                .frame(maxHeight: codeqlResults.isEmpty ? .infinity : 200)
                .background(Color(nsColor: .textBackgroundColor).opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator.opacity(0.4), lineWidth: 1))
            }

            if !codeqlError.isEmpty {
                Text(codeqlError)
                    .uiFont(.caption)
                    .foregroundStyle(SemanticColors.role("dangerText"))
            }

            Divider()

            if codeqlResults.isEmpty && !codeqlScannedAt.isEmpty && codeqlError.isEmpty && !codeqlScanning {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.shield.fill")
                        .foregroundStyle(SemanticColors.role("successText"))
                    Text(english ? "0 cross-file issues found by CodeQL (\(codeqlScannedAt))." : "CodeQL によるファイル横断の脆弱性は検出されませんでした（\(codeqlScannedAt)）。")
                        .uiFont(.caption.weight(.medium))
                }
                .padding(.vertical, 8)
            } else if !codeqlResults.isEmpty {
                Text(english ? "CodeQL Findings (\(codeqlResults.count)) · \(codeqlScannedAt)" : "CodeQL 検出結果（\(codeqlResults.count)件）· \(codeqlScannedAt)")
                    .uiFont(.caption.bold())
                    .foregroundStyle(.secondary)
                List(Array(codeqlResults.enumerated()), id: \.offset) { _, item in
                    let tier = item["tier"] ?? ((item["severity"] ?? "") == "high" ? "P1" : "P2")
                    let tierCol = SemanticColors.tierColor(tier)
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(tier)
                                .uiFont(.caption2.bold())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(tierCol.opacity(0.18), in: Capsule())
                                .foregroundStyle(tierCol)
                            if let repo = item["repo"], !repo.isEmpty {
                                Text(repo)
                                    .uiFont(.caption2.weight(.semibold))
                                    .foregroundStyle(.secondary)
                            }
                            Text(item["rule_id"] ?? "")
                                .uiFont(.caption.monospaced().bold())
                        }
                        if let f = item["file"], !f.isEmpty {
                            Text(f).uiFont(.caption2.monospaced()).foregroundStyle(.secondary)
                        }
                        if let m = item["message"], !m.isEmpty {
                            Text(m).uiFont(.caption2).foregroundStyle(.primary).lineLimit(3)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(18)
        .frame(width: 740, height: 560)
    }

    private func parseCodeqlFindings(_ raw: [[String: Any]]) -> [[String: String]] {
        raw.map { d in
            let sev = (d["severity"] as? String) ?? "medium"
            let fallbackTier = sev == "high" ? "P1" : (sev == "medium" ? "P2" : "P3")
            return [
                "repo": (d["repo"] as? String) ?? "",
                "rule_id": (d["rule_id"] as? String) ?? "",
                "severity": sev,
                "tier": (d["tier"] as? String) ?? fallbackTier,
                "file": (d["file"] as? String) ?? "",
                "message": (d["message"] as? String) ?? "",
            ]
        }
    }

    private func applyCodeqlJob(_ job: [String: Any]?) {
        guard let job else { return }
        let running = (job["running"] as? Bool) ?? false
        codeqlScanning = running
        codeqlJobProgress = (job["progress"] as? Double) ?? 0
        codeqlJobElapsed = (job["elapsed_seconds"] as? Int) ?? 0
        codeqlJobEta = (job["eta_seconds"] as? Int) ?? 0
        codeqlJobCompleted = (job["completed"] as? Int) ?? 0
        codeqlJobTotal = (job["total"] as? Int) ?? 0
        codeqlJobTarget = (job["current_target"] as? String) ?? ""
        codeqlJobStage = (job["stage"] as? String) ?? ""
        if !running, let err = job["error"] as? String, !err.isEmpty {
            codeqlError = err
        }
    }

    private func loadCodeqlState() async {
        guard backend.isReady else { return }
        do {
            let json = try await requestJSON("/api/codeql/state")
            let scanned = (json["last_scanned_at"] as? String) ?? ""
            let repos = (json["scanned_repos"] as? [String]) ?? []
            let raw = (json["findings"] as? [[String: Any]]) ?? []
            let parsed = parseCodeqlFindings(raw)
            let job = json["job"] as? [String: Any]
            let isRunning = (job?["running"] as? Bool) ?? false
            await MainActor.run {
                codeqlScannedAt = scanned
                codeqlScannedRepos = repos
                codeqlResults = parsed
                applyCodeqlJob(job)
            }
            if isRunning {
                Task { await pollCodeqlJob() }
            }
        } catch {
            // non-fatal
        }
    }

    private func pollCodeqlJob() async {
        while backend.isReady {
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            do {
                let json = try await requestJSON("/api/codeql/state")
                let scanned = (json["last_scanned_at"] as? String) ?? ""
                let repos = (json["scanned_repos"] as? [String]) ?? []
                let raw = (json["findings"] as? [[String: Any]]) ?? []
                let parsed = parseCodeqlFindings(raw)
                let job = json["job"] as? [String: Any]
                let running = (job?["running"] as? Bool) ?? false
                await MainActor.run {
                    codeqlScannedAt = scanned
                    codeqlScannedRepos = repos
                    codeqlResults = parsed
                    applyCodeqlJob(job)
                }
                if !running {
                    await refreshEngineStatus(force: false)
                    break
                }
            } catch {
                await MainActor.run { codeqlScanning = false }
                break
            }
        }
    }

    private func runCodeqlScan(priorityOnly: Bool) async {
        guard backend.isReady, !codeqlScanning else { return }
        if !priorityOnly && codeqlSelectedRepoIds.isEmpty { return }
        await MainActor.run {
            codeqlError = ""
        }
        do {
            let payload: [String: Any] = priorityOnly
                ? ["priority_only": true, "async": true]
                : ["diagram_ids": Array(codeqlSelectedRepoIds.prefix(5)), "priority_only": false, "async": true]
            let json = try await requestJSON("/api/codeql/scan", body: payload)
            let ok = (json["ok"] as? Bool) ?? false
            if !ok {
                await MainActor.run { codeqlError = (json["error"] as? String) ?? "CodeQL scan failed." }
                return
            }
            let job = json["job"] as? [String: Any]
            await MainActor.run {
                codeqlScanning = true
                applyCodeqlJob(job)
            }
            Task { await pollCodeqlJob() }
        } catch {
            await MainActor.run {
                codeqlScanning = false
                codeqlError = error.localizedDescription
            }
        }
    }

    private func refreshEngineStatus(force: Bool) async {
        guard backend.isReady,
              let url = URL(string: "http://127.0.0.1:\(backend.port)/api/engines/status\(force ? "?force=1" : "")") else { return }
        do {
            let (data, _) = try await URLSession.shared.data(from: url)
            guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
            var versions: [String: String] = [:]
            if let tools = json["tools"] as? [String: [String: Any]] {
                for (name, info) in tools {
                    if (info["installed"] as? Bool) == true, let v = info["version"] as? String {
                        versions[name] = v
                    }
                }
            }
            var aiDesc = ""
            if let ai = json["ai"] as? [String: Any] {
                let primary = (ai["active_provider"] as? String) ?? ""
                let sec = (ai["secondary_provider"] as? String) ?? "none"
                let conf = (ai["configured"] as? [String]) ?? []
                if sec != "none" && !sec.isEmpty {
                    aiDesc = "Primary: \(primary) / 2nd: \(sec)"
                } else if !conf.isEmpty {
                    aiDesc = conf.prefix(3).joined(separator: ", ")
                }
            }
            let trivyAt = (json["trivy_db_at"] as? String) ?? ""
            let eolAt = (json["eol_db_at"] as? String) ?? ""
            let yaraCount = (json["yara_rule_count"] as? Int) ?? 5
            let yaraAt = (json["yara_updated_at"] as? String) ?? ""
            let fCounts = (json["finding_counts"] as? [String: [String: Int]]) ?? [:]
            let dastAt = (json["dast_scanned_at"] as? String) ?? ""
            let dastCnt = (json["dast_target_count"] as? Int) ?? 0
            let dastScanned = (json["dast_scanned_count"] as? Int) ?? 0
            let codeqlAt = (json["codeql_scanned_at"] as? String) ?? ""
            let codeqlScanned = (json["codeql_scanned_count"] as? Int) ?? 0
            let owaspCat = json["owasp_catalog"] as? [String: Any]
            let owaspVer = (owaspCat?["active_version"] as? String) ?? "2025"
            let owaspAt = (owaspCat?["checked_at"] as? String) ?? ""
            let owaspUpd = (owaspCat?["update_available"] as? Bool) ?? false
            let owaspUpVer = (owaspCat?["upstream_latest_version"] as? String) ?? owaspVer
            await MainActor.run {
                engineToolVersions = versions
                engineFindingCounts = fCounts
                if !eolAt.isEmpty { engineEolDbAt = eolAt }
                engineAiSummary = aiDesc
                engineYaraRuleCount = yaraCount
                owaspActiveVersion = owaspVer
                owaspCheckedAt = owaspAt
                owaspUpdateAvailable = owaspUpd
                owaspUpstreamVersion = owaspUpVer
                engineYaraUpdatedAt = yaraAt
                dastScannedAt = dastAt
                dastTargetCount = dastCnt
                dastScannedCount = dastScanned
                codeqlScannedAt = codeqlAt
                codeqlScannedCount = codeqlScanned
                if !trivyAt.isEmpty {
                    vulnDbTrivyAt = trivyAt
                }
            }
        } catch {
            // non-fatal
        }
    }

    private func updateAuditEngine(target: String) async {
        guard backend.isReady, let url = URL(string: "http://127.0.0.1:\(backend.port)/api/engines/update-db") else { return }
        await MainActor.run {
            updatingAuditTarget = target
            auditDbUpdateNotice = ""
        }
        defer { Task { @MainActor in updatingAuditTarget = nil } }
        do {
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: ["target": target])
            let (data, _) = try await URLSession.shared.data(for: req)
            if let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                let msg = (json["message"] as? String) ?? ""
                await MainActor.run { auditDbUpdateNotice = msg }
            }
            await refreshEngineStatus(force: true)
            DispatchQueue.main.asyncAfter(deadline: .now() + 5.0) {
                auditDbUpdateNotice = ""
            }
        } catch {
            await MainActor.run { auditDbUpdateNotice = english ? "Update failed" : "更新に失敗しました" }
        }
    }

    private func updateAllFeedsAndDatabases() async {
        await refreshThreatFeed(force: true)
        await updateAuditEngine(target: "all")
    }

    @ViewBuilder
    private func threatFeedCard() -> some View {
        let matchedItems = threatFeedItems.filter { $0.matchStatus != "not_affected" }
        let filteredItems = threatFeedShowAll ? threatFeedItems : matchedItems
        let tfPageSize = max(1, threatFeedPageSize)
        let tfTotalPages = max(1, (filteredItems.count + tfPageSize - 1) / tfPageSize)
        let tfSafePage = min(max(0, threatFeedPageIndex), tfTotalPages - 1)
        let tfStart = tfSafePage * tfPageSize
        let tfEnd = min(filteredItems.count, tfStart + tfPageSize)
        let visibleItems = tfStart < tfEnd ? Array(filteredItems[tfStart..<tfEnd]) : []

        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    if !threatFeedSourceWarnings.isEmpty {
                        Label(
                            english
                                ? "Feed unavailable: \(threatFeedSourceWarnings.joined(separator: ", "))"
                                : "一部取得失敗: \(threatFeedSourceWarnings.joined(separator: ", "))",
                            systemImage: "exclamationmark.triangle.fill"
                        )
                        .uiFont(.caption2.bold())
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(SemanticColors.role("warningText").opacity(0.16), in: Capsule())
                        .foregroundStyle(SemanticColors.role("warningText"))
                    }

                    if !threatFeedStacks.isEmpty {
                        Text(english ? "Loaded Repo Stacks:" : "読込済リポジトリ構成:")
                            .uiFont(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 6) {
                                ForEach(threatFeedStacks, id: \.name) { st in
                                    Button {
                                        selectedStackPopover = (selectedStackPopover == st.name) ? nil : st.name
                                    } label: {
                                        HStack(spacing: 4) {
                                            Text(st.name)
                                                .uiFont(.caption2.monospaced().weight(.medium))
                                            Text("\(st.repos.count)")
                                                .uiFont(.caption2.monospacedDigit().bold())
                                                .foregroundStyle(.secondary)
                                        }
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 3)
                                        .background(Color.primary.opacity(0.06), in: Capsule())
                                        .overlay(Capsule().stroke(Color.secondary.opacity(0.25), lineWidth: 0.8))
                                        .foregroundStyle(.primary)
                                    }
                                    .buttonStyle(.plain)
                                    .help(english ? "Click to view \(st.repos.count) repositories using \(st.name)" : "クリックして \(st.name) を使用している \(st.repos.count) リポジトリを表示")
                                    .popover(
                                        isPresented: Binding(
                                            get: { selectedStackPopover == st.name },
                                            set: { if !$0 && selectedStackPopover == st.name { selectedStackPopover = nil } }
                                        ),
                                        arrowEdge: .bottom
                                    ) {
                                        VStack(alignment: .leading, spacing: 8) {
                                            HStack {
                                                Text(english ? "\(st.name) — \(st.repos.count) repositories" : "\(st.name) を使用中のリポジトリ（\(st.repos.count)件）")
                                                    .uiFont(.caption.bold())
                                                Spacer()
                                            }
                                            Divider()
                                            ScrollView {
                                                VStack(alignment: .leading, spacing: 4) {
                                                    ForEach(st.repos, id: \.repo) { r in
                                                        Button {
                                                            selectedStackPopover = nil
                                                            if !r.id.isEmpty {
                                                                selection = ["repo:\(r.id)"]
                                                            }
                                                        } label: {
                                                            HStack(spacing: 6) {
                                                                Image(systemName: "folder.fill")
                                                                    .uiFont(.caption2)
                                                                    .foregroundStyle(.secondary)
                                                                Text(r.repo)
                                                                    .uiFont(.caption.monospaced())
                                                                    .foregroundStyle(.primary)
                                                                    .lineLimit(1)
                                                                Spacer()
                                                                Image(systemName: "arrow.up.right")
                                                                    .uiFont(.caption2)
                                                                    .foregroundStyle(.tertiary)
                                                            }
                                                            .padding(.horizontal, 6)
                                                            .padding(.vertical, 4)
                                                            .contentShape(Rectangle())
                                                        }
                                                        .buttonStyle(.plain)
                                                    }
                                                }
                                            }
                                            .frame(maxHeight: 240)
                                        }
                                        .padding(12)
                                        .frame(width: 320)
                                    }
                                }
                            }
                        }
                    }
                    Spacer(minLength: 8)
                    if !threatFeedShowAll && !matchedItems.isEmpty {
                        Button {
                            let allItems = matchedItems.flatMap { drilldownItemsForThreat($0) }
                            copyDrilldownFixPrompt(for: groupedDrilldownItems(allItems))
                        } label: {
                            Label(
                                english ? "Copy Batch Request (\(matchedItems.count))" : "一括修正依頼をコピー (\(matchedItems.count))",
                                systemImage: "doc.on.doc"
                            )
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    Picker("", selection: Binding(
                        get: { threatFeedShowAll },
                        set: { newVal in
                            threatFeedShowAll = newVal
                            threatFeedPageIndex = 0
                        }
                    )) {
                        Text(english ? "Affected (\(matchedItems.count))" : "影響あり (\(matchedItems.count))").tag(false)
                        Text(english ? "All Threats (\(threatFeedItems.count))" : "最新脅威すべて (\(threatFeedItems.count))").tag(true)
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .fixedSize()
                }

                let compactFreshnessParts: [String] = {
                    var parts: [String] = []
                    if !vulnDbFeedAt.isEmpty {
                        parts.append(english ? "KEV/GHSA \(vulnDbFeedAt)" : "KEV/GHSA \(vulnDbFeedAt)")
                    }
                    if !vulnDbOsvEpssAt.isEmpty {
                        parts.append("OSV \(vulnDbOsvEpssAt)")
                    }
                    if !vulnDbTrivyAt.isEmpty {
                        parts.append("Trivy \(vulnDbTrivyAt)")
                    }
                    return parts
                }()
                let compactFreshnessText = compactFreshnessParts.joined(separator: " · ")

                HStack(spacing: 10) {
                    if loadingThreatFeed && threatFeedItems.isEmpty {
                        ProgressView().controlSize(.small)
                        Text(english ? "Fetching CISA KEV & GHSA Critical feeds..." : "CISA KEV / GHSA 公式フィードを取得・照合中…")
                            .uiFont(.caption)
                            .foregroundStyle(.secondary)
                    } else if visibleItems.isEmpty {
                        Image(systemName: "checkmark.shield.fill")
                            .foregroundStyle(SemanticColors.role("successText"))
                        Text(
                            english
                                ? "Matched 0 of \(threatFeedItems.count) recent KEV/GHSA threats across \(threatFeedScannedRepos) repos."
                                : "緊急脅威 \(threatFeedItems.count)件を読込済 \(threatFeedScannedRepos)リポジトリと照合済 — 該当なし"
                        )
                        .uiFont(.caption.weight(.medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    } else {
                        Image(systemName: "clock.badge.checkmark")
                            .uiFont(.caption)
                            .foregroundStyle(.secondary)
                        if !compactFreshnessText.isEmpty {
                            Text(compactFreshnessText)
                                .uiFont(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }

                    Spacer(minLength: 8)

                    if visibleItems.isEmpty && !compactFreshnessText.isEmpty {
                        HStack(spacing: 4) {
                            Image(systemName: "clock")
                                .uiFont(.caption2)
                                .foregroundStyle(.tertiary)
                            Text(compactFreshnessText)
                                .uiFont(.caption2.monospacedDigit())
                                .foregroundStyle(.tertiary)
                                .lineLimit(1)
                        }
                    } else if !filteredItems.isEmpty {
                        listPaginationControls(
                            pageSize: $threatFeedPageSize,
                            pageIndex: $threatFeedPageIndex,
                            totalPages: tfTotalPages
                        )
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))

                if !visibleItems.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(visibleItems) { item in
                            HStack(alignment: .top, spacing: 10) {
                                let isConfirmed = item.matchStatus == "confirmed"
                                let isStack = item.matchStatus == "stack_match"
                                let badgeColor: Color = isConfirmed
                                    ? SemanticColors.role("dangerText")
                                    : (isStack ? SemanticColors.role("warningText") : SemanticColors.role("successText"))
                                let badgeLabel: String = isConfirmed
                                    ? (english ? "CONFIRMED" : "脆弱性該当")
                                    : (isStack ? (english ? "STACK MATCH" : "利用技術該当") : (english ? "SAFE" : "該当なし"))
                                Text(badgeLabel)
                                    .uiFont(.caption2.bold())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(badgeColor.opacity(0.16), in: Capsule())
                                    .foregroundStyle(badgeColor)
                                    .frame(width: 78, alignment: .center)

                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        let tierColor = SemanticColors.tierColor(item.priorityTier)
                                        let hasRegisteredFinding = item.matchedRepos.contains { !$0.findingRefs.isEmpty }
                                        if hasRegisteredFinding {
                                            Text(item.priorityTier)
                                                .uiFont(.caption2.monospaced().bold())
                                                .padding(.horizontal, 5)
                                                .padding(.vertical, 1)
                                                .background(tierColor.opacity(0.18), in: RoundedRectangle(cornerRadius: 4))
                                                .foregroundStyle(tierColor)
                                                .help(english ? "Registered in the \(item.priorityTier) findings list" : "\(item.priorityTier) 一覧に登録済みの指摘です")
                                        } else {
                                            Text(english ? "\(item.priorityTier)-equiv." : "参考 \(item.priorityTier)相当")
                                                .uiFont(.caption2.bold())
                                                .padding(.horizontal, 5)
                                                .padding(.vertical, 1)
                                                .overlay(RoundedRectangle(cornerRadius: 4).stroke(tierColor.opacity(0.5), style: StrokeStyle(lineWidth: 1, dash: [3, 2])))
                                                .foregroundStyle(tierColor.opacity(0.85))
                                                .help(english
                                                    ? "Severity-based reference only. No finding is registered in the \(item.priorityTier) list because the repository audit has not flagged it."
                                                    : "公開脅威の重大度による参考表示です。リポジトリの監査で検出されていないため、\(item.priorityTier) 一覧には登録されていません。")
                                        }
                                        Text(item.source)
                                            .uiFont(.caption2.bold())
                                            .foregroundStyle(item.source == "CISA KEV" ? SemanticColors.role("dangerText") : SemanticColors.role("infoText"))
                                        if !item.cve.isEmpty {
                                            Text(item.cve)
                                                .uiFont(.caption2.monospaced().weight(.semibold))
                                        }
                                        if !item.published.isEmpty {
                                            Text(item.published)
                                                .uiFont(.caption2.monospaced())
                                                .foregroundStyle(.tertiary)
                                        }
                                    }
                                    Text(item.title)
                                        .uiFont(.caption.weight(.medium))
                                        .lineLimit(2)
                                    if !item.matchedRepos.isEmpty {
                                        VStack(alignment: .leading, spacing: 4) {
                                            ForEach(Array(item.matchedRepos.prefix(4).enumerated()), id: \.offset) { _, mr in
                                                HStack(spacing: 6) {
                                                    if !mr.findingRefs.isEmpty {
                                                        ForEach(Array(mr.findingRefs.prefix(3).enumerated()), id: \.offset) { _, rf in
                                                            let pillColor: Color = rf.tier == "P0"
                                                                ? Color(red: 0.92, green: 0.24, blue: 0.28)
                                                                : (rf.tier == "P1" ? .orange : (rf.tier == "P2" ? .yellow : SemanticColors.role("infoText")))
                                                            Button {
                                                                jumpToThreatFinding(diagramId: mr.diagramId, ref: rf)
                                                            } label: {
                                                                Text("\(rf.indexCode) ↗")
                                                                    .uiFont(.caption2.monospaced().bold())
                                                                    .padding(.horizontal, 6)
                                                                    .padding(.vertical, 1)
                                                                    .background(pillColor.opacity(0.18), in: RoundedRectangle(cornerRadius: 4))
                                                                    .foregroundStyle(pillColor)
                                                            }
                                                            .buttonStyle(.plain)
                                                            .help(english ? "Jump to \(rf.indexCode) in \(mr.repo)" : "\(mr.repo) の \(rf.indexCode) へ移動")
                                                        }
                                                    } else {
                                                        Text(english ? "No P0–P3 finding" : "監査指摘なし")
                                                            .uiFont(.caption2)
                                                            .padding(.horizontal, 5)
                                                            .padding(.vertical, 1)
                                                            .background(Color.secondary.opacity(0.16), in: RoundedRectangle(cornerRadius: 4))
                                                            .foregroundStyle(.secondary)
                                                    }
                                                    Button {
                                                        if let firstRef = mr.findingRefs.first {
                                                            jumpToThreatFinding(diagramId: mr.diagramId, ref: firstRef)
                                                        } else if !mr.diagramId.isEmpty {
                                                            repoAuditReturnToDashboard = true
                                                            coordinator.page = .audit
                                                            selection = ["repo:\(mr.diagramId)"]
                                                        }
                                                    } label: {
                                                        Text(mr.evidence.isEmpty ? "\(mr.repo) ↗" : "\(mr.repo) (\(mr.evidence)) ↗")
                                                            .uiFont(.caption2.monospaced())
                                                            .foregroundStyle(badgeColor)
                                                            .lineLimit(1)
                                                    }
                                                    .buttonStyle(.plain)
                                                    .help(english ? "Open \(mr.repo) audit view" : "\(mr.repo) の監査画面を開く")
                                                }
                                            }
                                        }
                                        .padding(.top, 2)
                                    }
                                }
                                Spacer(minLength: 4)
                                HStack(spacing: 6) {
                                    if !item.matchedRepos.isEmpty {
                                        let threatItems = drilldownItemsForThreat(item)
                                        let allReq = !threatItems.isEmpty && threatItems.allSatisfy { remediationRequests[$0.fingerprint]?.status == "requested" }
                                        Button {
                                            if allReq {
                                                pendingUnmarkItems = threatItems
                                            } else {
                                                Task { await toggleRemediationRequest(items: threatItems, requested: true) }
                                            }
                                        } label: {
                                            Image(systemName: allReq ? "checkmark.circle.fill" : "paperplane")
                                                .foregroundStyle(allReq ? SemanticColors.role("infoText") : .secondary)
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                        .help(allReq ? (english ? "Unmark requested" : "依頼済みを解除") : (english ? "Mark as requested" : "依頼済みにする"))

                                        Button {
                                            copyDrilldownFixPrompt(for: groupedDrilldownItems(threatItems))
                                        } label: {
                                            Label(english ? "Copy" : "依頼コピー", systemImage: "doc.on.doc")
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                    if let url = URL(string: item.url), !item.url.isEmpty {
                                        Button {
                                            NSWorkspace.shared.open(url)
                                        } label: {
                                            Image(systemName: "arrow.up.right.square")
                                                .uiFont(.caption)
                                        }
                                        .buttonStyle(.borderless)
                                        .help(item.url)
                                    }
                                }
                            }
                            .padding(.vertical, 4)
                            if item.id != visibleItems.last?.id {
                                Divider()
                            }
                        }
                    }
                }
            }
            .padding(12)
        }
    }

    private func drilldownItemsForThreat(_ item: ThreatFeedItem) -> [DrilldownFindingItem] {
        var out: [DrilldownFindingItem] = []
        let threatTitle = item.cve.isEmpty ? item.title : "[\(item.source)] \(item.cve) — \(item.title)"
        for mr in item.matchedRepos {
            if !mr.findingRefs.isEmpty {
                for rf in mr.findingRefs {
                    out.append(DrilldownFindingItem(
                        id: "threat-\(item.id)-\(mr.diagramId)-\(rf.fingerprint)",
                        diagramId: mr.diagramId,
                        repoName: mr.repo,
                        tier: rf.tier.isEmpty ? item.priorityTier : rf.tier,
                        title: rf.title.isEmpty ? threatTitle : rf.title,
                        file: rf.file.isEmpty ? mr.evidence : rf.file,
                        reason: item.source,
                        fingerprint: rf.fingerprint,
                        indexCode: rf.indexCode,
                        description: item.title,
                        fixCommand: ""
                    ))
                }
            } else {
                let fp = "threat:\(item.cve.isEmpty ? item.id : item.cve):\(mr.repo)"
                out.append(DrilldownFindingItem(
                    id: fp,
                    diagramId: mr.diagramId,
                    repoName: mr.repo,
                    tier: item.priorityTier,
                    title: threatTitle,
                    file: mr.evidence.isEmpty ? "dependencies" : mr.evidence,
                    reason: item.source,
                    fingerprint: fp,
                    indexCode: item.priorityTier,
                    description: item.title,
                    fixCommand: ""
                ))
            }
        }
        return out
    }

    private func copyResolvedForAIVerification(records: [RemediationRequestRecord], tierLabel: String) {
        guard !records.isEmpty else { return }
        var lines: [String] = []
        lines.append("# ✅ Security Remediation Verification Request (\(tierLabel) · \(records.count) resolved)")
        lines.append("")
        lines.append("Please verify that the following findings marked as resolved by RepoAUDT Mac have been completely and safely remediated:")
        lines.append("1. Confirm the vulnerable code / hardcoded credential is completely removed from the current branch (HEAD).")
        lines.append("2. For secrets/credentials, check whether the value still exists in Git history or other branches, and whether provider-side revocation/rotation is required.")
        lines.append("3. Confirm no regressions or broken references were introduced by the fix.")
        lines.append("")
        for rec in records {
            let badge = rec.indexCode.isEmpty ? rec.tier : rec.indexCode
            lines.append("## [\(badge)] \(rec.title)")
            lines.append("- **Repository**: `\(rec.repo)`")
            lines.append("- **File**: `\(rec.file)`")
            if let sha = rec.resolvedCommit, !sha.isEmpty {
                lines.append("- **Resolved Commit**: `\(String(sha.prefix(12)))`")
            }
            if let reqDate = formattedAnalysisDate(rec.requestedAt) {
                lines.append("- **Requested At**: \(reqDate)")
            }
            if let resAt = rec.resolvedAt, let resDate = formattedAnalysisDate(resAt) {
                lines.append("- **Resolved Detected At**: \(resDate)")
            }
            lines.append("")
        }
        lines.append("---")
        lines.append("")
        lines.append("# 再検出されなかった指摘の AI 確認依頼（\(tierLabel) · 再検出なし \(records.count)件）")
        lines.append("")
        lines.append("RepoAUDT Mac で再検出なしとなった上記 \(records.count) 件について、以下を確認してください：")
        lines.append("1. 最新コード（HEAD）から脆弱性・ハードコードされた認証情報が完全に除去されているか。")
        lines.append("2. シークレット漏洩の場合、Git 履歴や他ブランチへの残存およびプロバイダ側での無効化（Revoke / Rotate）が完了しているか。")
        lines.append("3. 修正による既存機能への副作用・参照切れがないか。")

        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
        let notice = english
            ? "Copied \(records.count) resolved finding(s) for AI verification."
            : "修正済み \(records.count)件の AI 確認用レポートをコピーしました。"
        drilldownCopyNotice = notice
        DispatchQueue.main.asyncAfter(deadline: .now() + 3.0) {
            if drilldownCopyNotice == notice { drilldownCopyNotice = nil }
        }
    }

    private func filteredDrilldownItems(_ items: [DrilldownFindingItem]) -> [DrilldownFindingItem] {
        let base: [DrilldownFindingItem]
        switch drilldownRequestFilter {
        case "unrequested":
            base = items.filter { remediationRequests[$0.fingerprint]?.status != "requested" }
        case "requested":
            base = items.filter { remediationRequests[$0.fingerprint]?.status == "requested" }
        case "unverifiable":
            base = items.filter(\.isUnverifiable)
        default:
            base = items
        }
        if drilldownCauseFilter == "ALL" {
            return base
        }
        return base.filter { $0.normalizedVerificationState == drilldownCauseFilter }
    }

    private func applyRemediationSummary(_ json: [String: Any]) async {
        let rawMap = json["requests"] as? [String: [String: Any]] ?? [:]
        var parsed: [String: RemediationRequestRecord] = [:]
        for (fp, d) in rawMap {
            parsed[fp] = RemediationRequestRecord(
                fingerprint: fp,
                indexCode: (d["index_code"] as? String) ?? "",
                repo: (d["repo"] as? String) ?? "",
                title: (d["title"] as? String) ?? "",
                file: (d["file"] as? String) ?? "",
                tier: (d["tier"] as? String) ?? "P1",
                status: (d["status"] as? String) ?? "requested",
                requestedAt: (d["requested_at"] as? String) ?? "",
                resolvedAt: d["resolved_at"] as? String,
                resolvedCommit: d["resolved_commit"] as? String,
                channel: (d["channel"] as? String) ?? "slack",
                note: (d["note"] as? String) ?? "",
                issueUrl: (d["issue_url"] as? String) ?? "",
                elapsedDays: (d["elapsed_days"] as? Int) ?? 0,
                diagramId: (d["diagram_id"] as? String) ?? "",
                description: (d["desc"] as? String) ?? "",
                priorityReason: (d["priority_reason"] as? String) ?? "",
                fixCommand: (d["fix_cmd"] as? String) ?? "",
                originalPriority: (d["original_priority"] as? String) ?? "",
                verificationStatus: (d["verification_status"] as? String) ?? "",
                verificationEvidence: (d["verification_evidence"] as? [String]) ?? [],
                nextVerificationStep: (d["next_verification_step"] as? String) ?? "",
                reachabilityStatus: (d["reachability_status"] as? String) ?? ""
            )
        }
        let reqCnt = (json["requested_count"] as? Int) ?? parsed.values.filter { $0.status == "requested" }.count
        let resCnt = (json["resolved_count"] as? Int) ?? parsed.values.filter { $0.status == "resolved" }.count
        let over3 = (json["overdue_3d_count"] as? Int) ?? 0
        await MainActor.run {
            remediationRequests = parsed
            remediationRequestedCount = reqCnt
            remediationResolvedCount = resCnt
            remediationOverdue3dCount = over3
        }
    }

    private func refreshRemediationRequests() async {
        guard backend.isReady else { return }
        do {
            let json = try await requestJSON("/api/remediation/requests")
            await applyRemediationSummary(json)
        } catch {
            // Non-fatal dashboard enhancement
        }
    }

    private func toggleRemediationRequest(items: [DrilldownFindingItem], requested: Bool) async {
        let payloadItems: [[String: Any]] = items.compactMap { it in
            let fp = it.fingerprint.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !fp.isEmpty else { return nil }
            return [
                "fingerprint": fp,
                "index_code": it.indexCode,
                "repo": it.repoName,
                "title": it.title,
                "file": it.file,
                "tier": it.tier
            ]
        }
        guard !payloadItems.isEmpty else { return }
        let snapshotBeforeUnmark: [RemediationRequestRecord] = !requested
            ? payloadItems.compactMap { dict in
                guard let fp = dict["fingerprint"] as? String else { return nil }
                return remediationRequests[fp]
            }
            : []
        do {
            let json = try await requestJSON("/api/remediation/requests", body: [
                "items": payloadItems,
                "requested": requested,
                "channel": "slack"
            ])
            await applyRemediationSummary(json)
            await MainActor.run {
                if !requested && !snapshotBeforeUnmark.isEmpty {
                    let token = UUID()
                    undoUnmarkToken = token
                    lastUnmarkedRecords = snapshotBeforeUnmark
                    drilldownCopyNotice = nil
                    DispatchQueue.main.asyncAfter(deadline: .now() + 15.0) {
                        if undoUnmarkToken == token {
                            lastUnmarkedRecords = []
                        }
                    }
                } else {
                    let notice = requested
                        ? (english ? "Marked \(payloadItems.count) item(s) as requested" : "\(payloadItems.count)件を依頼済みに記録しました")
                        : (english ? "Unmarked \(payloadItems.count) item(s)" : "\(payloadItems.count)件の依頼済みを解除しました")
                    drilldownCopyNotice = notice
                    DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) {
                        if drilldownCopyNotice == notice { drilldownCopyNotice = nil }
                    }
                }
            }
        } catch {
            await MainActor.run {
                drilldownCopyNotice = error.localizedDescription
            }
        }
    }

    private func undoLastUnmark() async {
        let records = await MainActor.run { () -> [RemediationRequestRecord] in
            let snap = lastUnmarkedRecords
            lastUnmarkedRecords = []
            return snap
        }
        guard !records.isEmpty else { return }
        let payloadItems: [[String: Any]] = records.map { rec in
            var dict: [String: Any] = [
                "fingerprint": rec.fingerprint,
                "index_code": rec.indexCode,
                "repo": rec.repo,
                "title": rec.title,
                "file": rec.file,
                "tier": rec.tier,
                "status": rec.status,
                "requested_at": rec.requestedAt,
                "channel": rec.channel,
                "note": rec.note,
                "issue_url": rec.issueUrl
            ]
            if let ra = rec.resolvedAt { dict["resolved_at"] = ra }
            if let rc = rec.resolvedCommit { dict["resolved_commit"] = rc }
            return dict
        }
        do {
            let json = try await requestJSON("/api/remediation/requests", body: [
                "items": payloadItems,
                "requested": true
            ])
            await applyRemediationSummary(json)
            await MainActor.run {
                let notice = english
                    ? "Restored \(records.count) requested item(s)"
                    : "\(records.count)件の依頼済みを元に戻しました"
                drilldownCopyNotice = notice
                DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) {
                    if drilldownCopyNotice == notice { drilldownCopyNotice = nil }
                }
            }
        } catch {
            await MainActor.run {
                drilldownCopyNotice = error.localizedDescription
            }
        }
    }

    @ViewBuilder
    private func undoUnmarkToastBar() -> some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.uturn.backward.circle.fill")
                .foregroundStyle(SemanticColors.role("warningText"))
            Text(
                english
                    ? "Unmarked \(lastUnmarkedRecords.count) requested item(s)"
                    : "\(lastUnmarkedRecords.count)件の依頼済みを解除しました"
            )
            .uiFont(.caption.weight(.semibold))
            Button {
                Task { await undoLastUnmark() }
            } label: {
                Text(english ? "Undo" : "元に戻す")
                    .uiFont(.caption.weight(.bold))
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            Button {
                lastUnmarkedRecords = []
            } label: {
                Image(systemName: "xmark")
                    .uiFont(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(.ultraThinMaterial, in: Capsule())
        .overlay(Capsule().stroke(SemanticColors.role("warningText").opacity(0.5), lineWidth: 1))
        .shadow(color: .black.opacity(0.28), radius: 8, y: 3)
        .padding(.bottom, 16)
        .transition(.opacity)
    }

    private func clearRemediationRecord(_ record: RemediationRequestRecord) async {
        let snapshot = [record]
        do {
            let json = try await requestJSON("/api/remediation/requests", body: [
                "items": [["fingerprint": record.fingerprint]],
                "requested": false
            ])
            await applyRemediationSummary(json)
            await MainActor.run {
                let token = UUID()
                undoUnmarkToken = token
                lastUnmarkedRecords = snapshot
                DispatchQueue.main.asyncAfter(deadline: .now() + 15.0) {
                    if undoUnmarkToken == token {
                        lastUnmarkedRecords = []
                    }
                }
            }
        } catch {
            // Ignore non-fatal clear error
        }
    }

    private func createGitHubIssue(for group: DrilldownFindingGroup, repo: String) async {
        guard creatingIssueGroupID == nil else { return }
        await MainActor.run { creatingIssueGroupID = group.id }
        defer { Task { @MainActor in creatingIssueGroupID = nil } }

        var bodyLines: [String] = [
            "## Security Remediation Request ([\(group.tier)])",
            "",
            "**Finding**: \(group.title)",
            "",
            "### Target Locations"
        ]
        for item in group.items {
            let loc = item.file.isEmpty ? item.title : item.file
            bodyLines.append("- `\(loc)`")
        }
        let checklist = remediationChecklist(for: group, isEnglish: true)
        if !checklist.isEmpty {
            bodyLines.append("")
            bodyLines.append("### Action Checklist")
            for (idx, step) in checklist.enumerated() {
                bodyLines.append("\(idx + 1). \(step)")
            }
        }
        let payloadItems: [[String: Any]] = group.items.compactMap { it in
            guard !it.fingerprint.isEmpty else { return nil }
            return ["fingerprint": it.fingerprint, "repo": it.repoName, "title": it.title, "file": it.file, "tier": it.tier]
        }
        do {
            let json = try await requestJSON("/api/remediation/github-issue", body: [
                "repo": repo,
                "title": "[\(group.tier)] Security: \(group.title)".prefix(160).description,
                "body": bodyLines.joined(separator: "\n"),
                "items": payloadItems
            ])
            await applyRemediationSummary(json)
            let urlStr = (json["issue_url"] as? String) ?? ""
            await MainActor.run {
                if let url = URL(string: urlStr), !urlStr.isEmpty {
                    NSWorkspace.shared.open(url)
                }
                let notice = english
                    ? "Created GitHub Issue & marked requested"
                    : "GitHub Issue を起票し依頼済みに記録しました"
                drilldownCopyNotice = notice
                DispatchQueue.main.asyncAfter(deadline: .now() + 3.0) {
                    if drilldownCopyNotice == notice { drilldownCopyNotice = nil }
                }
            }
        } catch {
            await MainActor.run {
                drilldownCopyNotice = error.localizedDescription
            }
        }
    }

    private func remediationTrackerSummaryBar() -> some View {
        let pendingRecords = remediationRequests.values
            .filter { $0.status == "requested" }
            .sorted { lhs, rhs in
                if lhs.tier != rhs.tier { return lhs.tier < rhs.tier }
                if lhs.elapsedDays != rhs.elapsedDays { return lhs.elapsedDays > rhs.elapsedDays }
                return lhs.indexCode < rhs.indexCode
            }
        let resolvedRecords = remediationRequests.values
            .filter { $0.status == "resolved" }
            .sorted { lhs, rhs in
                let lAt = lhs.resolvedAt ?? ""
                let rAt = rhs.resolvedAt ?? ""
                if lAt != rAt { return lAt > rAt }
                if lhs.tier != rhs.tier { return lhs.tier < rhs.tier }
                return lhs.indexCode < rhs.indexCode
            }
        let tierOrder = ["P0", "P1", "P2", "P3"]
        let pendingElapsedPills: [(tier: String, text: String, isUrgent: Bool)] = tierOrder.compactMap { tier in
            let items = pendingRecords.filter { $0.tier == tier }
            guard !items.isEmpty else { return nil }
            var byDays: [Int: Int] = [:]
            for it in items {
                byDays[max(0, it.elapsedDays), default: 0] += 1
            }
            let maxDays = byDays.keys.max() ?? 0
            let parts = byDays.keys.sorted(by: >).map { d -> String in
                let cnt = byDays[d] ?? 0
                return english ? "\(d)d: \(cnt)" : "\(d)日経過 \(cnt)件"
            }
            return (
                tier: tier,
                text: "\(tier): \(parts.joined(separator: " / "))",
                isUrgent: tier == "P0" || maxDays >= 3
            )
        }
        let resolvedBreakdownText: String = {
            let parts = tierOrder.compactMap { tier -> String? in
                let cnt = resolvedRecords.filter { $0.tier == tier }.count
                return cnt > 0 ? "\(tier): \(cnt)" : nil
            }
            return parts.isEmpty ? "" : "（\(parts.joined(separator: " · "))）"
        }()

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                Button {
                    withAnimation(.easeInOut(duration: 0.16)) {
                        remediationTrackerCardCollapsed.toggle()
                    }
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: remediationTrackerCardCollapsed ? "chevron.right" : "chevron.down")
                            .uiFont(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .frame(width: 12)
                        Image(systemName: "paperplane.circle.fill")
                            .uiFont(.title3)
                            .foregroundStyle(SemanticColors.role("infoText"))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(english ? "Remediation Request Tracker" : "修正依頼トラッカー（Slack / GitHub Issue）")
                                .uiFont(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                            HStack(spacing: 10) {
                                Text(english ? "Pending: \(remediationRequestedCount)" : "対応待ち: \(remediationRequestedCount)件")
                                    .uiFont(.caption.monospacedDigit().weight(.medium))
                                    .foregroundStyle(SemanticColors.role("infoText"))
                                if remediationResolvedCount > 0 {
                                    Text(
                                        english
                                            ? "✅ Resolved: \(remediationResolvedCount)\(resolvedBreakdownText)"
                                            : "✅ 再検出なし: \(remediationResolvedCount)件\(resolvedBreakdownText)"
                                    )
                                    .uiFont(.caption.monospacedDigit().weight(.semibold))
                                    .foregroundStyle(SemanticColors.role("successText"))
                                }
                            }
                        }
                        Spacer(minLength: 8)
                        if !pendingElapsedPills.isEmpty {
                            HStack(spacing: 6) {
                                Image(systemName: "alarm.fill")
                                    .uiFont(.caption)
                                    .foregroundStyle(SemanticColors.role("warningText"))
                                ForEach(pendingElapsedPills, id: \.tier) { pill in
                                    let tint = SemanticColors.tierColor(pill.tier)
                                    Text(pill.text)
                                        .uiFont(.caption.monospacedDigit().weight(.semibold))
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(tint.opacity(0.16), in: Capsule())
                                        .foregroundStyle(tint)
                                }
                            }
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if !remediationTrackerCardCollapsed {
                    let baseRecords = remediationTrackerTab == "pending" ? pendingRecords : resolvedRecords
                    let tierOrder = ["P0", "P1", "P2", "P3"]
                    let filteredPendingRecords = remediationTrackerTierFilter == "ALL"
                        ? pendingRecords
                        : pendingRecords.filter { $0.tier.uppercased() == remediationTrackerTierFilter }
                    let filteredResolvedRecords = remediationTrackerTierFilter == "ALL"
                        ? resolvedRecords
                        : resolvedRecords.filter { $0.tier.uppercased() == remediationTrackerTierFilter }
                    let activeListCount = remediationTrackerTab == "pending" ? filteredPendingRecords.count : filteredResolvedRecords.count
                    let trPageSize = max(1, remediationTrackerPageSize)
                    let trTotalPages = max(1, (activeListCount + trPageSize - 1) / trPageSize)
                    let trSafePage = min(max(0, remediationTrackerPageIndex), trTotalPages - 1)
                    let trStart = trSafePage * trPageSize
                    let trEnd = min(activeListCount, trStart + trPageSize)

                    Divider()
                    HStack(spacing: 10) {
                        Picker("", selection: Binding(
                            get: { remediationTrackerTab },
                            set: { newTab in
                                remediationTrackerTab = newTab
                                remediationTrackerPageIndex = 0
                            }
                        )) {
                            Text(english ? "Pending (\(pendingRecords.count))" : "対応待ち (\(pendingRecords.count))").tag("pending")
                            Text(english ? "Not detected (\(resolvedRecords.count))" : "再検出なし (\(resolvedRecords.count))").tag("resolved")
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                        .frame(width: 280)

                        if remediationTrackerTab == "pending" && !filteredPendingRecords.isEmpty {
                            let filterPrefix = remediationTrackerTierFilter == "ALL" ? "" : "\(remediationTrackerTierFilter) "
                            Button {
                                copyTrackerRemediationRequest(
                                    records: filteredPendingRecords,
                                    feedbackKey: "tracker_batch",
                                    tierFilter: remediationTrackerTierFilter
                                )
                            } label: {
                                Label(
                                    copiedRevocationKey == "tracker_batch"
                                        ? (english ? "Copied!" : "コピー済")
                                        : (english
                                            ? "Copy \(filterPrefix)Pending (\(filteredPendingRecords.count))"
                                            : "\(filterPrefix)一括修正依頼をコピー (\(filteredPendingRecords.count))"),
                                    systemImage: copiedRevocationKey == "tracker_batch" ? "checkmark" : "doc.on.doc"
                                )
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }

                        Spacer()

                        if activeListCount > 0 {
                            listPaginationControls(
                                pageSize: $remediationTrackerPageSize,
                                pageIndex: $remediationTrackerPageIndex,
                                totalPages: trTotalPages
                            )
                        }
                    }

                    // P0-P3 priority tier filter pills
                    HStack(spacing: 6) {
                        let allSelected = remediationTrackerTierFilter == "ALL"
                        Button {
                            remediationTrackerTierFilter = "ALL"
                            remediationTrackerPageIndex = 0
                        } label: {
                            Text(english ? "All (\(baseRecords.count))" : "すべて (\(baseRecords.count))")
                                .uiFont(.caption.monospacedDigit().weight(allSelected ? .bold : .medium))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(
                                    allSelected ? Color.accentColor.opacity(0.22) : Color(nsColor: .controlBackgroundColor),
                                    in: Capsule()
                                )
                                .overlay(
                                    Capsule().stroke(allSelected ? Color.accentColor : Color.secondary.opacity(0.25), lineWidth: 1)
                                )
                                .foregroundStyle(allSelected ? Color.accentColor : .secondary)
                        }
                        .buttonStyle(.plain)

                        ForEach(tierOrder, id: \.self) { tier in
                            let count = baseRecords.filter { $0.tier.uppercased() == tier }.count
                            let isSelected = remediationTrackerTierFilter == tier
                            let tint = SemanticColors.tierColor(tier)
                            Button {
                                remediationTrackerTierFilter = tier
                                remediationTrackerPageIndex = 0
                            } label: {
                                Text("\(tier) (\(count))")
                                    .uiFont(.caption.monospacedDigit().weight(isSelected ? .bold : .medium))
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 4)
                                    .background(
                                        isSelected ? tint.opacity(0.22) : Color(nsColor: .controlBackgroundColor),
                                        in: Capsule()
                                    )
                                    .overlay(
                                        Capsule().stroke(isSelected ? tint : Color.secondary.opacity(0.25), lineWidth: 1)
                                    )
                                    .foregroundStyle(isSelected ? tint : (count > 0 ? tint.opacity(0.85) : .secondary.opacity(0.55)))
                            }
                            .buttonStyle(.plain)
                        }
                        Spacer()
                    }

                    if remediationTrackerTab == "pending" {
                        if filteredPendingRecords.isEmpty {
                            Text(
                                remediationTrackerTierFilter == "ALL"
                                    ? (english ? "No pending remediation requests." : "現在「対応待ち」の修正依頼はありません。")
                                    : (english ? "No pending \(remediationTrackerTierFilter) remediation requests." : "現在「対応待ち」の \(remediationTrackerTierFilter) 修正依頼はありません。")
                            )
                                .uiFont(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.vertical, 6)
                        } else {
                            let pendingSlice = trStart < trEnd ? Array(filteredPendingRecords[trStart..<trEnd]) : []
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(pendingSlice) { rec in
                                    let tierTint = SemanticColors.tierColor(rec.tier)
                                    let elapsedTint: Color = rec.elapsedDays >= 3 ? SemanticColors.role("warningText") : SemanticColors.role("infoText")
                                    let reqDateStr = formattedAnalysisDate(rec.requestedAt).map { String($0.prefix(10)) } ?? ""
                                    let statusText = reqDateStr.isEmpty
                                        ? (english ? "\(rec.elapsedDays)d elapsed" : "\(rec.elapsedDays)日経過")
                                        : (english ? "Requested \(reqDateStr) · \(rec.elapsedDays)d elapsed" : "\(reqDateStr) 依頼 · \(rec.elapsedDays)日経過")

                                    let isExpanded = expandedTrackerIds.contains(rec.id)
                                    VStack(alignment: .leading, spacing: 0) {
                                        HStack(spacing: 10) {
                                            Button {
                                                withAnimation(.easeInOut(duration: 0.16)) {
                                                    if isExpanded {
                                                        expandedTrackerIds.remove(rec.id)
                                                    } else {
                                                        expandedTrackerIds.insert(rec.id)
                                                    }
                                                }
                                            } label: {
                                                HStack(spacing: 10) {
                                                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                                                        .uiFont(.caption2.weight(.semibold))
                                                        .foregroundStyle(.secondary)
                                                        .frame(width: 10)
                                                    Text(rec.indexCode.isEmpty ? rec.tier : rec.indexCode)
                                                        .uiFont(.caption2.monospaced().bold())
                                                        .padding(.horizontal, 6)
                                                        .padding(.vertical, 2)
                                                        .background(tierTint.opacity(0.18), in: Capsule())
                                                        .foregroundStyle(tierTint)
                                                    VStack(alignment: .leading, spacing: 2) {
                                                        Text(localizedFindingTitle(rec.title))
                                                            .uiFont(.caption.weight(.semibold))
                                                            .foregroundStyle(.primary)
                                                            .lineLimit(isExpanded ? nil : 1)
                                                        HStack(spacing: 8) {
                                                            Text("\(rec.repo) · \(rec.file)")
                                                                .uiFont(.caption2.monospaced())
                                                                .foregroundStyle(.secondary)
                                                                .lineLimit(1)
                                                            Text(statusText)
                                                                .uiFont(.caption2.monospacedDigit().weight(.semibold))
                                                                .foregroundStyle(elapsedTint)
                                                        }
                                                    }
                                                    Spacer(minLength: 0)
                                                }
                                                .contentShape(Rectangle())
                                            }
                                            .buttonStyle(.plain)

                                            HStack(spacing: 6) {
                                                Button {
                                                    copyTrackerRemediationRequest(records: [rec], feedbackKey: "tracker_\(rec.id)")
                                                } label: {
                                                    Label(
                                                        copiedRevocationKey == "tracker_\(rec.id)"
                                                            ? (english ? "Copied" : "コピー済")
                                                            : (english ? "Copy" : "依頼コピー"),
                                                        systemImage: copiedRevocationKey == "tracker_\(rec.id)" ? "checkmark" : "doc.on.doc"
                                                    )
                                                    .foregroundStyle(.primary)
                                                }
                                                .buttonStyle(.bordered)
                                                .controlSize(.small)

                                                Button {
                                                    pendingUnmarkItems = [
                                                        DrilldownFindingItem(
                                                            id: rec.fingerprint,
                                                            diagramId: rec.diagramId,
                                                            repoName: rec.repo,
                                                            tier: rec.tier,
                                                            title: rec.title,
                                                            file: rec.file,
                                                            reason: rec.priorityReason,
                                                            fingerprint: rec.fingerprint,
                                                            indexCode: rec.indexCode
                                                        )
                                                    ]
                                                } label: {
                                                    Text(english ? "Unmark" : "解除")
                                                        .foregroundStyle(.primary)
                                                }
                                                .buttonStyle(.bordered)
                                                .controlSize(.small)
                                            }
                                        }

                                        if isExpanded {
                                            Divider().padding(.vertical, 6)
                                            remediationTrackerDetailBlock(rec)
                                        }
                                    }
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 6)
                                    .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(isExpanded ? tierTint.opacity(0.45) : Color(nsColor: .separatorColor).opacity(0.4)))
                                }
                            }
                        }
                    } else {
                        if filteredResolvedRecords.isEmpty {
                            Text(
                                remediationTrackerTierFilter == "ALL"
                                    ? (english ? "No undetected findings recorded yet." : "再検出なしの項目はまだありません。")
                                    : (english ? "No undetected \(remediationTrackerTierFilter) findings recorded yet." : "\(remediationTrackerTierFilter) の再検出なし項目はまだありません。")
                            )
                                .uiFont(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.vertical, 6)
                        } else {
                            let resolvedSlice = trStart < trEnd ? Array(filteredResolvedRecords[trStart..<trEnd]) : []
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(resolvedSlice) { rec in
                                    let isExpanded = expandedTrackerIds.contains(rec.id)
                                    VStack(alignment: .leading, spacing: 0) {
                                        HStack(spacing: 10) {
                                            Button {
                                                withAnimation(.easeInOut(duration: 0.16)) {
                                                    if isExpanded {
                                                        expandedTrackerIds.remove(rec.id)
                                                    } else {
                                                        expandedTrackerIds.insert(rec.id)
                                                    }
                                                }
                                            } label: {
                                                HStack(spacing: 10) {
                                                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                                                        .uiFont(.caption2.weight(.semibold))
                                                        .foregroundStyle(.secondary)
                                                        .frame(width: 10)
                                                    Image(systemName: "checkmark.circle.fill")
                                                        .foregroundStyle(SemanticColors.role("successText"))
                                                    if !rec.indexCode.isEmpty {
                                                        let badgeTint = SemanticColors.tierColor(rec.tier)
                                                        Text(rec.indexCode)
                                                            .uiFont(.caption2.monospaced().bold())
                                                            .padding(.horizontal, 6)
                                                            .padding(.vertical, 2)
                                                            .background(badgeTint.opacity(0.18), in: Capsule())
                                                            .foregroundStyle(badgeTint)
                                                    }
                                                    VStack(alignment: .leading, spacing: 2) {
                                                        Text(localizedFindingTitle(rec.title))
                                                            .uiFont(.caption.weight(.semibold))
                                                            .foregroundStyle(.primary)
                                                            .lineLimit(isExpanded ? nil : 1)
                                                        HStack(spacing: 8) {
                                                            Text("\(rec.repo) · \(rec.file)")
                                                                .uiFont(.caption2.monospaced())
                                                                .foregroundStyle(.secondary)
                                                                .lineLimit(1)
                                                            let resDateStr = rec.resolvedAt.flatMap { formattedAnalysisDate($0) } ?? ""
                                                            let sha = rec.resolvedCommit ?? ""
                                                            if !resDateStr.isEmpty || !sha.isEmpty {
                                                                let resolvedLabel: String = {
                                                                    if !resDateStr.isEmpty && !sha.isEmpty {
                                                                        return english
                                                                            ? "\(resDateStr) · Fixed at \(sha)"
                                                                            : "\(resDateStr) · コミット \(sha) で解消確認"
                                                                    } else if !resDateStr.isEmpty {
                                                                        return english ? "Fixed \(resDateStr)" : "\(resDateStr) 解消確認"
                                                                    } else {
                                                                        return english ? "Fixed at \(sha)" : "コミット \(sha) で解消確認"
                                                                    }
                                                                }()
                                                                Text(resolvedLabel)
                                                                    .uiFont(.caption2.monospaced())
                                                                    .foregroundStyle(SemanticColors.role("successText"))
                                                                    .lineLimit(1)
                                                            }
                                                        }
                                                    }
                                                    Spacer(minLength: 0)
                                                }
                                                .contentShape(Rectangle())
                                            }
                                            .buttonStyle(.plain)

                                            Button {
                                                Task { await clearRemediationRecord(rec) }
                                            } label: {
                                                Text(english ? "Dismiss" : "クリア")
                                                    .foregroundStyle(.primary)
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)
                                        }

                                        if isExpanded {
                                            Divider().padding(.vertical, 6)
                                            remediationTrackerDetailBlock(rec)
                                        }
                                    }
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 6)
                                    .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(isExpanded ? SemanticColors.role("successText").opacity(0.45) : Color(nsColor: .separatorColor).opacity(0.4)))
                                }
                            }
                        }
                    }
                }
            }
            .padding(12)
        }
    }

    @ViewBuilder
    private func remediationTrackerDetailBlock(_ rec: RemediationRequestRecord) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if !rec.priorityReason.isEmpty || !rec.verificationStatus.isEmpty || !rec.reachabilityStatus.isEmpty {
                HStack(spacing: 6) {
                    if !rec.priorityReason.isEmpty {
                        Text(rec.priorityReason)
                            .uiFont(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(SemanticColors.tierColor(rec.tier).opacity(0.14), in: Capsule())
                            .foregroundStyle(SemanticColors.tierColor(rec.tier))
                    }
                    if !rec.verificationStatus.isEmpty {
                        Text(english ? "Status: \(rec.verificationStatus)" : "検証: \(rec.verificationStatus)")
                            .uiFont(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.accentColor.opacity(0.14), in: Capsule())
                            .foregroundStyle(Color.accentColor)
                    }
                    if !rec.reachabilityStatus.isEmpty {
                        Text(english ? "Reachability: \(rec.reachabilityStatus)" : "到達性: \(rec.reachabilityStatus)")
                            .uiFont(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            if !rec.description.isEmpty {
                Text(rec.description)
                    .uiFont(.caption)
                    .foregroundStyle(.primary.opacity(0.88))
                    .textSelection(.enabled)
            } else {
                Text(english ? "No additional description recorded for this item." : "この項目の詳細説明は記録されていません。")
                    .uiFont(.caption)
                    .foregroundStyle(.tertiary)
            }

            if !rec.verificationEvidence.isEmpty {
                Text((english ? "Evidence: " : "根拠: ") + rec.verificationEvidence.joined(separator: " · "))
                    .uiFont(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }

            if !rec.nextVerificationStep.isEmpty {
                Text((english ? "Next check: " : "次に確認すること: ") + rec.nextVerificationStep)
                    .uiFont(.caption2)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }

            if !rec.fixCommand.isEmpty {
                HStack(spacing: 8) {
                    Text(rec.fixCommand)
                        .uiFont(.caption2.monospaced())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 6))
                        .textSelection(.enabled)
                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(rec.fixCommand, forType: .string)
                        copiedRevocationKey = "cmd_\(rec.id)"
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) {
                            if copiedRevocationKey == "cmd_\(rec.id)" { copiedRevocationKey = nil }
                        }
                    } label: {
                        Image(systemName: copiedRevocationKey == "cmd_\(rec.id)" ? "checkmark" : "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
            }

            if !rec.note.isEmpty {
                Text((english ? "Note: " : "メモ: ") + rec.note)
                    .uiFont(.caption2)
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 10) {
                if !rec.channel.isEmpty {
                    Label(rec.channel.uppercased(), systemImage: "paperplane")
                        .uiFont(.caption2)
                        .foregroundStyle(.secondary)
                }
                if let resolvedAt = rec.resolvedAt, !resolvedAt.isEmpty {
                    let resDateStr = formattedAnalysisDate(resolvedAt) ?? resolvedAt
                    Text(english ? "Resolved: \(resDateStr)" : "解消確認: \(resDateStr)")
                        .uiFont(.caption2.monospacedDigit())
                        .foregroundStyle(SemanticColors.role("successText"))
                }
                if !rec.issueUrl.isEmpty, let url = URL(string: rec.issueUrl) {
                    Link(destination: url) {
                        Label(english ? "Open Issue" : "Issue を開く", systemImage: "arrow.up.right.square")
                            .uiFont(.caption2)
                    }
                }
                Spacer()
                if !rec.diagramId.isEmpty {
                    Button {
                        selection = ["repo:\(rec.diagramId)"]
                    } label: {
                        Label(english ? "Open Repository" : "リポジトリを開く", systemImage: "arrow.right.circle")
                            .uiFont(.caption2)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
            }
        }
        .padding(.leading, 20)
        .padding(.bottom, 4)
    }

    private func runCrossCheck(for item: DrilldownFindingItem) {
        crossCheckTarget = item
        crossCheckLoading = true
        crossCheckResult = nil
        crossCheckError = nil
        Task {
            defer { Task { @MainActor in crossCheckLoading = false } }
            do {
                let resp = try await requestJSON("/api/audit/cross-check", body: [
                    "repo": item.repoName,
                    "diagram_id": item.diagramId,
                    "finding": [
                        "title": item.title,
                        "file": item.file,
                        "tier": item.tier,
                        "reason": item.reason,
                        "description": item.description,
                    ]
                ])
                func parseSide(_ raw: Any?) -> CrossCheckSideResult? {
                    guard let d = raw as? [String: Any] else { return nil }
                    return CrossCheckSideResult(
                        ok: (d["ok"] as? Bool) ?? false,
                        provider: (d["provider"] as? String) ?? "",
                        model: (d["model"] as? String) ?? "",
                        verdict: (d["verdict"] as? String) ?? "needs_review",
                        confidence: (d["confidence"] as? String) ?? "medium",
                        summary: (d["summary"] as? String) ?? "",
                        action: (d["action"] as? String) ?? ""
                    )
                }
                let parsed = CrossCheckResponse(
                    mode: (resp["mode"] as? String) ?? "static_only",
                    consensus: (resp["consensus"] as? String) ?? "static_only",
                    consensusLabel: (resp["consensus_label"] as? String) ?? "",
                    note: (resp["note"] as? String) ?? "",
                    codeContextLoaded: (resp["code_context_loaded"] as? Bool) ?? false,
                    codeContextError: (resp["code_context_error"] as? String) ?? "",
                    primary: parseSide(resp["primary"]),
                    secondary: parseSide(resp["secondary"])
                )
                await MainActor.run { crossCheckResult = parsed }
            } catch {
                await MainActor.run { crossCheckError = error.localizedDescription }
            }
        }
    }

    private func plainRiskSummary(for item: DrilldownFindingItem) -> (impact: String, action: String) {
        let combined = "\(item.title) \(item.reason) \(item.description)".lowercased()
        if combined.contains("インジェクション") && (combined.contains("actions") || combined.contains("head_ref") || combined.contains("cwe-78") || combined.contains("shell")) {
            return (
                english
                    ? "An attacker can craft a branch name or PR title containing shell metacharacters to execute arbitrary commands on the CI runner, potentially stealing repository tokens or compromising self-hosted infrastructure."
                    : "攻撃者がブランチ名や PR タイトルにシェル特殊文字（$(...) など）を含めることで、CI ランナー上で任意のコマンドを実行でき、トークン窃取やセルフホスト環境の乗っ取りにつながる危険があります。",
                english
                    ? "Pass untrusted GitHub contexts via step `env:` variables and quote them (e.g. `\"$HEAD_REF\"`) instead of interpolating `${{ ... }}` directly inside `run:`."
                    : "`run:` 内で `${{ github.head_ref }}` 等を直接展開せず、ステップの `env:` に定義して `\"$HEAD_REF\"` のように環境変数経由で参照してください。"
            )
        }
        if combined.contains("シークレット") || combined.contains("gitleaks") || combined.contains("private") && combined.contains("key") || combined.contains(".env") || combined.contains("exposed credential") {
            return (
                english
                    ? "Exposed API keys, passwords, or private keys in Git history can be used by unauthorized parties to access cloud resources, exfiltrate data, or incur fraudulent charges."
                    : "API キー・パスワード・秘密鍵がソースコードや Git 履歴に残っていると、第三者による不正アクセス・データ漏洩・高額課金につながる危険があります。",
                english
                    ? "Revoke and rotate the credential on the provider side first, then move it to environment variables or a secret manager and remove it from Git."
                    : "まずプロバイダ側で該当キーを即時無効化・再発行し、環境変数またはシークレットマネージャーへ移行したうえでリポジトリから削除してください。"
            )
        }
        if combined.contains("middleware") || combined.contains("bypass") || combined.contains("認可バイパス") || combined.contains("cwe-285") || combined.contains("cwe-863") {
            return (
                english
                    ? "Attackers may bypass authentication or authorization middleware using crafted requests/headers and reach protected admin pages or private APIs without valid credentials."
                    : "細工されたリクエストやヘッダーにより認証・認可チェック（Middleware 等）をすり抜け、ログインなしで管理画面や保護 API へ不正アクセスされる危険があります。",
                english
                    ? "Upgrade the affected package to the patched version and enforce server-side authorization checks in API/data layers as defense in depth."
                    : "対象パッケージを修正済みバージョンへ更新し、API 側でもサーバーサイドの認証・認可チェックを確実に実施してください。"
            )
        }
        if combined.contains("self-hosted") || combined.contains("セルフホスト") {
            return (
                english
                    ? "Running untrusted pull request code on a shared self-hosted runner allows malicious PRs to persist on the host, steal secrets, or move laterally into internal networks."
                    : "未検証の PR コードを共有セルフホストランナー上で実行すると、ランナーホストの乗っ取り・シークレット窃取・社内ネットワークへの横展開につながる危険があります。",
                english
                    ? "Move offline/test jobs to GitHub-hosted ephemeral runners (`ubuntu-latest`) or isolate self-hosted runners as ephemeral containers."
                    : "オフラインテスト等は GitHub ホストの使い捨てランナー（`ubuntu-latest`）へ移行するか、エフェメラル構成で隔離してください。"
            )
        }
        if combined.contains("xss") || combined.contains("cross-site scripting") || combined.contains("cwe-79") {
            return (
                english
                    ? "Specially crafted HTML/content can execute arbitrary JavaScript in an admin's or user's browser, enabling session hijacking or unauthorized actions."
                    : "細工された HTML や入力を表示したユーザー／管理者のブラウザ上で任意の JavaScript が実行され、セッション乗っ取りや不正操作につながる危険があります。",
                english
                    ? "Upgrade the vulnerable library and restrict unsafe HTML embedding/sanitization settings."
                    : "対象ライブラリを修正済みバージョンへ更新し、安全でない HTML 埋め込み設定を制限してください。"
            )
        }
        if combined.contains("ssrf") || combined.contains("cwe-918") {
            return (
                english
                    ? "Attackers can trick the server into sending requests to internal services or cloud metadata endpoints (169.254.169.254), exposing internal data or credentials."
                    : "サーバーから社内ネットワークやクラウドメタデータ（認証情報等）へ意図しないリクエストを送信させられ、内部情報や権限が漏洩する危険があります。",
                english
                    ? "Update the affected HTTP/IP library and validate outbound target URLs against an allowlist."
                    : "対象パッケージを更新し、外部リクエスト先 URL を許可リストで検証してください。"
            )
        }
        if combined.contains("prototype pollution") || combined.contains("cwe-1321") {
            return (
                english
                    ? "Attacker-controlled input can alter JavaScript object prototypes, potentially causing proxy hijacking (MITM), validation bypass, or denial of service."
                    : "外部入力によって JavaScript オブジェクトの基底挙動が書き換えられ、通信乗っ取り（MITM）・入力検証回避・アプリ停止につながる危険があります。",
                english
                    ? "Upgrade the dependency to the patched release."
                    : "依存パッケージを修正済みバージョンへアップデートしてください。"
            )
        }
        if combined.contains("remote code execution") || combined.contains("rce") || combined.contains("任意コード実行") || combined.contains("cwe-94") {
            return (
                english
                    ? "Remote attackers may execute arbitrary code on the application server, risking full system compromise and data theft."
                    : "外部からの細工された入力でサーバー上の任意コードが実行され、システム全体の乗っ取りやデータ漏洩につながる重大な危険があります。",
                english
                    ? "Upgrade the affected package immediately and verify whether the vulnerable feature/endpoint is exposed."
                    : "対象パッケージを優先的に修正版へ更新し、該当機能やエンドポイントが外部公開されていないか確認してください。"
            )
        }
        if combined.contains("sql injection") || combined.contains("cwe-89") {
            return (
                english
                    ? "Crafted inputs could manipulate database queries to read, modify, or delete sensitive records."
                    : "入力値に不正な SQL を紛れ込ませることで、データベースの内容を不正閲覧・改ざん・削除される危険があります。",
                english
                    ? "Update the library and use parameterized queries / strict input validation."
                    : "ライブラリを更新し、パラメータ化クエリと厳格な入力検証を適用してください。"
            )
        }
        let fallbackImpact = item.description.isEmpty
            ? (item.reason.isEmpty ? (english ? "Potential security or reliability risk detected by static/AI audit." : "静的解析または AI 監査で検出されたセキュリティ・品質リスクです。") : item.reason)
            : String(item.description.prefix(260))
        let fallbackAction = item.fixCommand.isEmpty
            ? (english ? "Inspect the affected file and apply the recommended remediation." : "対象ファイルを確認し、推奨される修正を適用してください。")
            : item.fixCommand
        return (fallbackImpact, fallbackAction)
    }

    @ViewBuilder
    private func riskGuidePopoverView(for item: DrilldownFindingItem, itemCount: Int, repoCount: Int) -> some View {
        let summary = plainRiskSummary(for: item)
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                Text(item.tier)
                    .uiFont(.caption2.bold())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(item.tierColor.opacity(0.18), in: Capsule())
                    .foregroundStyle(item.tierColor)
                Text(english ? "Risk & Impact Guide" : "この指摘の危険性・影響")
                    .uiFont(.headline)
                Spacer()
                Text(english ? "\(itemCount) items · \(repoCount) repos" : "\(itemCount)件 · \(repoCount)リポジトリ")
                    .uiFont(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            Text(item.title)
                .uiFont(.subheadline.weight(.semibold))
                .fixedSize(horizontal: false, vertical: true)

            Divider()

            VStack(alignment: .leading, spacing: 4) {
                Label(english ? "What could go wrong?" : "どういう危険があるか", systemImage: "exclamationmark.triangle.fill")
                    .uiFont(.caption.bold())
                    .foregroundStyle(item.tierColor)
                Text(summary.impact)
                    .uiFont(.callout)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if !item.reason.isEmpty {
                VStack(alignment: .leading, spacing: 3) {
                    Text(english ? "Why this priority?" : "優先度の根拠")
                        .uiFont(.caption.bold())
                        .foregroundStyle(.secondary)
                    Text(item.reason)
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                Label(english ? "Recommended fix" : "推奨される対処方法", systemImage: "wrench.and.screwdriver.fill")
                    .uiFont(.caption.bold())
                    .foregroundStyle(SemanticColors.role("infoText"))
                Text(summary.action)
                    .uiFont(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                if !item.fixCommand.isEmpty {
                    Text(item.fixCommand)
                        .uiFont(.caption2.monospaced())
                        .padding(6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(nsColor: .textBackgroundColor).opacity(0.6), in: RoundedRectangle(cornerRadius: 6))
                        .textSelection(.enabled)
                }
            }

            if !item.description.isEmpty && item.description != summary.impact {
                Divider()
                VStack(alignment: .leading, spacing: 3) {
                    Text(english ? "Technical details" : "技術詳細")
                        .uiFont(.caption.bold())
                        .foregroundStyle(.secondary)
                    Text(String(item.description.prefix(420)))
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(16)
        .frame(width: 440)
    }

    @ViewBuilder
    private func crossCheckResultSheet(for item: DrilldownFindingItem) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label(english ? "AI Cross-Check" : "AI クロスチェック検証", systemImage: "checkmark.seal.fill")
                    .uiFont(.title3.bold())
                if !item.indexCode.isEmpty {
                    Text(item.indexCode)
                        .uiFont(.caption.monospaced().bold())
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(item.tierColor.opacity(0.18), in: Capsule())
                        .foregroundStyle(item.tierColor)
                }
                Spacer()
                Button(english ? "Close" : "閉じる") {
                    crossCheckTarget = nil
                }
                .keyboardShortcut(.cancelAction)
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(item.title).uiFont(.subheadline.weight(.semibold))
                Text("\(item.repoName) · \(item.file)")
                    .uiFont(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }
            Divider()
            if crossCheckLoading {
                VStack(spacing: 10) {
                    ProgressView()
                    Text(english ? "Verifying actual code with configured AI model(s)…" : "設定済みの AI モデルで実コードの到達可能性を検証中…")
                        .uiFont(.callout)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let err = crossCheckError {
                Label(err, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(SemanticColors.role("dangerText"))
            } else if let res = crossCheckResult {
                let bannerColor: Color = {
                    switch res.consensus {
                    case "agreed_confirmed", "single_confirmed": return SemanticColors.role("dangerText")
                    case "agreed_false_positive", "single_likely_false_positive": return SemanticColors.role("successText")
                    case "static_only": return SemanticColors.role("infoText")
                    default: return SemanticColors.role("warningText")
                    }
                }()
                HStack(spacing: 8) {
                    Image(systemName: res.mode == "dual_ai" ? "person.2.fill" : "cpu")
                    Text(res.consensusLabel.isEmpty ? res.consensus : res.consensusLabel)
                        .uiFont(.subheadline.bold())
                    Spacer()
                    Label(
                        res.codeContextLoaded
                            ? (english ? "Real Code Inspected" : "実コード参照済")
                            : (english ? "Metadata Only" : "実コード未取得（メタ情報のみ）"),
                        systemImage: res.codeContextLoaded ? "doc.text.magnifyingglass" : "exclamationmark.triangle"
                    )
                    .uiFont(.caption2.bold())
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(
                        (res.codeContextLoaded ? SemanticColors.role("successText") : SemanticColors.role("warningText")).opacity(0.16),
                        in: Capsule()
                    )
                    .foregroundStyle(res.codeContextLoaded ? SemanticColors.role("successText") : SemanticColors.role("warningText"))
                }
                .foregroundStyle(bannerColor)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(bannerColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 8))

                if !res.note.isEmpty {
                    Text(res.note).uiFont(.callout).foregroundStyle(.secondary)
                }

                HStack(alignment: .top, spacing: 12) {
                    if let p = res.primary {
                        crossCheckSideCard(title: english ? "Primary AI" : "メイン AI", side: p)
                    }
                    if let s = res.secondary {
                        crossCheckSideCard(title: english ? "Second-Opinion AI" : "セカンドオピニオン AI", side: s)
                    }
                }
                Spacer(minLength: 0)
            }
        }
        .padding(20)
    }

    @ViewBuilder
    private func crossCheckSideCard(title: String, side: CrossCheckSideResult) -> some View {
        let vColor: Color = side.verdict == "confirmed"
            ? SemanticColors.role("dangerText")
            : (side.verdict == "likely_false_positive" ? SemanticColors.role("successText") : SemanticColors.role("warningText"))
        let vLabel: String = {
            switch side.verdict {
            case "confirmed": return english ? "Confirmed" : "要対応（確認済）"
            case "likely_false_positive": return english ? "Likely False Positive" : "誤検知・影響なし"
            case "error": return english ? "Error" : "エラー"
            default: return english ? "Needs Review" : "要追加確認"
            }
        }()
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(title).uiFont(.caption.bold()).foregroundStyle(.secondary)
                    Spacer()
                    Text(vLabel)
                        .uiFont(.caption2.bold())
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(vColor.opacity(0.16), in: Capsule())
                        .foregroundStyle(vColor)
                }
                Text("\(side.provider) · \(side.model)")
                    .uiFont(.caption2.monospaced())
                    .foregroundStyle(.tertiary)
                Text(side.summary)
                    .uiFont(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                if !side.action.isEmpty {
                    Divider()
                    Text(side.action)
                        .uiFont(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(8)
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }

    @ViewBuilder
    private func addRepositorySheet() -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label(english ? "Add Repository" : "リポジトリを追加", systemImage: "plus.circle.fill")
                    .uiFont(.title3.bold())
                Spacer()
                Button(english ? "Close" : "閉じる") {
                    if !addingRepo {
                        showAddRepoSheet = false
                    }
                }
                .keyboardShortcut(.cancelAction)
                .disabled(addingRepo)
            }
            Text(
                english
                    ? "Enter a GitHub repository URL or owner/repo (supports /tree/<branch> or /commit/<sha>)."
                    : "GitHub リポジトリ URL または owner/repo を入力してください（/tree/<ブランチ> や /commit/<SHA> も指定可能）。"
            )
            .uiFont(.caption)
            .foregroundStyle(.secondary)

            TextField(
                english ? "https://github.com/owner/repo or owner/repo" : "https://github.com/owner/repo または owner/repo",
                text: $addRepoInput
            )
            .textFieldStyle(.roundedBorder)
            .disabled(addingRepo)
            .onSubmit {
                Task { await submitAddRepository() }
            }

            if let err = addRepoError, !err.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                    Text(err)
                }
                .uiFont(.caption)
                .foregroundStyle(SemanticColors.role("dangerText"))
                .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                if addingRepo {
                    ProgressView().controlSize(.small)
                    Text(english ? "Cloning and running security audit…" : "取得・セキュリティ監査を実行中…")
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button(english ? "Cancel" : "キャンセル") {
                    showAddRepoSheet = false
                }
                .disabled(addingRepo)
                Button {
                    Task { await submitAddRepository() }
                } label: {
                    Label(english ? "Start Analysis" : "解析を開始", systemImage: "play.fill")
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(addingRepo || addRepoInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
    }

    @ViewBuilder
    private func compactGlobalSyncBanner(_ progress: SyncProgressInfo) -> some View {
        let isRunning = progress.status == "running"
        let isError = progress.status == "error"
        let pct = progress.total > 0 ? min(1.0, Double(progress.completed) / Double(progress.total)) : 0
        HStack(spacing: 10) {
            if isRunning {
                ProgressView().controlSize(.small)
            } else {
                Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                    .foregroundStyle(SemanticColors.role(isError ? "dangerText" : "successText"))
            }
            Text(
                progress.currentRepo.isEmpty
                    ? progress.currentStage
                    : "\(progress.currentRepo) · \(progress.currentStage)"
            )
            .uiFont(.caption.weight(.medium))
            .lineLimit(1)
            .truncationMode(.middle)
            if isRunning && progress.total > 0 {
                ProgressView(value: pct)
                    .frame(width: 90)
                Text("\(progress.completed)/\(progress.total)")
                    .uiFont(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            if isRunning, let eta = progress.etaSeconds, eta > 0 {
                Text(english ? "ETA ~\(formatEta(eta))" : "残り約 \(formatEta(eta))")
                    .uiFont(.caption2.monospacedDigit())
                    .foregroundStyle(SemanticColors.role("infoText"))
            }
            Spacer(minLength: 4)
            if !isRunning {
                Button(english ? "Dismiss" : "閉じる") {
                    syncProgress = nil
                }
                .buttonStyle(.borderless)
                .uiFont(.caption2)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 7)
        .background(Color(nsColor: .controlBackgroundColor))
        .overlay(alignment: .bottom) {
            Divider()
        }
    }

    private func formatEta(_ seconds: Int) -> String {
        if seconds < 60 {
            return english ? "\(seconds)s" : "\(seconds)秒"
        }
        let mins = seconds / 60
        let secs = seconds % 60
        return english ? "\(mins)m \(secs)s" : "\(mins)分\(secs)秒"
    }

    private func submitAddRepository() async {
        let raw = addRepoInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty, !addingRepo else { return }
        let normalizedUrl: String = {
            if raw.hasPrefix("http://") || raw.hasPrefix("https://") || raw.hasPrefix("/") || raw.hasPrefix("~") {
                return raw
            }
            if raw.contains("/") {
                return "https://github.com/\(raw)"
            }
            return raw
        }()
        addingRepo = true
        addRepoError = nil
        do {
            let resp = try await requestJSON("/api/analyze", body: ["url": normalizedUrl, "async": true])
            if let err = resp["error"] as? String, !err.isEmpty {
                addRepoError = err
                addingRepo = false
                return
            }
            let jobId = resp["job_id"] as? String ?? ""
            addRepoInput = ""
            addingRepo = false
            showAddRepoSheet = false
            syncProgress = SyncProgressInfo(
                status: "running",
                total: 1,
                completed: 0,
                currentRepo: normalizedUrl,
                currentStage: english ? "Fetching repository…" : "リポジトリを取得中…",
                etaSeconds: nil,
                logs: [english ? "▶ Started analyzing \(normalizedUrl)…" : "▶ \(normalizedUrl) の解析を開始しました…"]
            )
            guard !jobId.isEmpty else {
                coordinator.send("refresh")
                return
            }
            Task {
                var finalDiagramId = ""
                var attempt = 0
                var consecutiveFailures = 0
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(1))
                    attempt += 1
                    guard let statusResp = try? await requestJSON("/api/sync/status?job_id=\(jobId)") else {
                        consecutiveFailures += 1
                        if consecutiveFailures >= 30 { break }
                        continue
                    }
                    consecutiveFailures = 0
                    let status = statusResp["status"] as? String ?? ""
                    let total = statusResp["total"] as? Int ?? 1
                    let completed = statusResp["completed"] as? Int ?? 0
                    let currentRepo = statusResp["current_repo"] as? String ?? ""
                    let currentStage = statusResp["current_stage"] as? String ?? ""
                    let etaSeconds = statusResp["eta_seconds"] as? Int
                    let logs = statusResp["logs"] as? [String] ?? []
                    if let did = statusResp["diagram_id"] as? String, !did.isEmpty {
                        finalDiagramId = did
                    }
                    syncProgress = SyncProgressInfo(
                        status: status,
                        total: total,
                        completed: completed,
                        currentRepo: currentRepo,
                        currentStage: currentStage,
                        etaSeconds: etaSeconds,
                        logs: logs
                    )
                    if attempt % 4 == 3 {
                        coordinator.send("refresh")
                    }
                    if status == "completed" || status == "error" || status == "idle" {
                        break
                    }
                }
                coordinator.send("refresh")
                await refreshAspmPortfolio()
                await refreshThreatFeed(force: true)
                await refreshRemediationRequests()
                if !finalDiagramId.isEmpty {
                    selection = ["repo:\(finalDiagramId)"]
                }
                if syncProgress?.status == "completed" && !showingAuditLog {
                    try? await Task.sleep(for: .seconds(6))
                    if syncProgress?.status == "completed" && !showingAuditLog {
                        withAnimation(.easeOut(duration: 0.25)) {
                            syncProgress = nil
                        }
                    }
                }
            }
        } catch {
            addRepoError = error.localizedDescription
            addingRepo = false
        }
    }

    @ViewBuilder
    private func remediationTrackerSheet() -> some View {
        let allRecords = remediationRequests.values.sorted { lhs, rhs in
            if lhs.status != rhs.status { return lhs.status == "requested" }
            return lhs.elapsedDays > rhs.elapsedDays
        }
        let allPending = allRecords.filter { $0.status == "requested" }
        let allResolved = allRecords.filter { $0.status == "resolved" }
        let pending = remediationTrackerTierFilter == "ALL"
            ? allPending
            : allPending.filter { $0.tier.uppercased() == remediationTrackerTierFilter }
        let resolved = remediationTrackerTierFilter == "ALL"
            ? allResolved
            : allResolved.filter { $0.tier.uppercased() == remediationTrackerTierFilter }
        let tierOrder = ["P0", "P1", "P2", "P3"]

        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(english ? "Remediation Request Tracker" : "修正依頼トラッカー（対応待ち・再検出なし）")
                    .uiFont(.title3.bold())
                Spacer()
                Text(english ? "Pending \(allPending.count) · Resolved \(allResolved.count)" : "対応待ち \(allPending.count)件 · 解消済 \(allResolved.count)件")
                    .uiFont(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Button(english ? "Close" : "閉じる") {
                    showRemediationTrackerSheet = false
                }
                .keyboardShortcut(.cancelAction)
            }
            if !allRecords.isEmpty {
                let activeTabRecords = remediationTrackerStatusTab == "pending" ? allPending : allResolved
                HStack(spacing: 10) {
                    Picker("", selection: $remediationTrackerStatusTab) {
                        Text(english ? "Pending (\(allPending.count))" : "対応待ち (\(allPending.count))").tag("pending")
                        Text(english ? "Resolved (\(allResolved.count))" : "修正済み (\(allResolved.count))").tag("resolved")
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: 240)

                    Divider().frame(height: 16)

                    let allSelected = remediationTrackerTierFilter == "ALL"
                    Button {
                        remediationTrackerTierFilter = "ALL"
                    } label: {
                        Text(english ? "All (\(activeTabRecords.count))" : "すべて (\(activeTabRecords.count))")
                            .uiFont(.caption.monospacedDigit().weight(allSelected ? .bold : .medium))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(allSelected ? Color.accentColor.opacity(0.22) : Color(nsColor: .controlBackgroundColor), in: Capsule())
                            .overlay(Capsule().stroke(allSelected ? Color.accentColor : Color.secondary.opacity(0.25), lineWidth: 1))
                            .foregroundStyle(allSelected ? Color.accentColor : .secondary)
                    }
                    .buttonStyle(.plain)

                    ForEach(tierOrder, id: \.self) { tier in
                        let count = activeTabRecords.filter { $0.tier.uppercased() == tier }.count
                        let isSelected = remediationTrackerTierFilter == tier
                        let tint = SemanticColors.tierColor(tier)
                        Button {
                            remediationTrackerTierFilter = tier
                        } label: {
                            Text("\(tier) (\(count))")
                                .uiFont(.caption.monospacedDigit().weight(isSelected ? .bold : .medium))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(isSelected ? tint.opacity(0.22) : Color(nsColor: .controlBackgroundColor), in: Capsule())
                                .overlay(Capsule().stroke(isSelected ? tint : Color.secondary.opacity(0.25), lineWidth: 1))
                                .foregroundStyle(isSelected ? tint : (count > 0 ? tint.opacity(0.85) : .secondary.opacity(0.55)))
                        }
                        .buttonStyle(.plain)
                    }
                    Spacer()
                }
            }
            Divider()
            if allRecords.isEmpty {
                ContentUnavailableView(
                    english ? "No tracked requests yet" : "記録された修正依頼はまだありません",
                    systemImage: "paperplane"
                )
            } else if remediationTrackerStatusTab == "pending" && pending.isEmpty {
                ContentUnavailableView(
                    english ? "No pending remediation requests" : "該当する対応待ちの修正依頼はありません",
                    systemImage: "checkmark.circle"
                )
            } else if remediationTrackerStatusTab == "resolved" && resolved.isEmpty {
                ContentUnavailableView(
                    english ? "No undetected items yet" : "該当する修正済みの項目はありません",
                    systemImage: "checkmark.seal"
                )
            } else {
                List {
                    if remediationTrackerStatusTab == "pending" && !pending.isEmpty {
                        Section {
                            ForEach(pending) { rec in
                                HStack(alignment: .top, spacing: 10) {
                                    Text(rec.indexCode.isEmpty ? rec.tier : rec.indexCode)
                                        .uiFont(.caption2.monospaced().bold())
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(SemanticColors.role(rec.tier == "P0" ? "dangerText" : "warningText").opacity(0.18), in: Capsule())
                                        .foregroundStyle(SemanticColors.role(rec.tier == "P0" ? "dangerText" : "warningText"))
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(localizedFindingTitle(rec.title)).uiFont(.subheadline.weight(.semibold)).lineLimit(2)
                                        Text("\(rec.repo) · \(rec.file)").uiFont(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                                        HStack(spacing: 8) {
                                            let col: Color = rec.elapsedDays >= 3 ? SemanticColors.role("warningText") : SemanticColors.role("infoText")
                                            let reqDateStr = formattedAnalysisDate(rec.requestedAt).map { String($0.prefix(10)) } ?? ""
                                            let statusText: String = {
                                                if reqDateStr.isEmpty {
                                                    return english ? "\(rec.elapsedDays)d elapsed" : "\(rec.elapsedDays)日経過"
                                                }
                                                return english
                                                    ? "Requested \(reqDateStr) · \(rec.elapsedDays)d elapsed"
                                                    : "\(reqDateStr) 依頼 · \(rec.elapsedDays)日経過"
                                            }()
                                            Text(statusText)
                                                .uiFont(.caption2.monospacedDigit().weight(.semibold))
                                                .foregroundStyle(col)
                                            if !rec.issueUrl.isEmpty, let url = URL(string: rec.issueUrl) {
                                                Button("GitHub Issue ↗") { NSWorkspace.shared.open(url) }
                                                    .buttonStyle(.link)
                                                    .uiFont(.caption2)
                                            }
                                        }
                                    }
                                    Spacer()
                                    HStack(spacing: 6) {
                                        Button {
                                            copyTrackerRemediationRequest(records: [rec], feedbackKey: "tracker_\(rec.id)")
                                        } label: {
                                            Label(
                                                copiedRevocationKey == "tracker_\(rec.id)"
                                                    ? (english ? "Copied" : "コピー済")
                                                    : (english ? "Copy Request" : "依頼コピー"),
                                                systemImage: copiedRevocationKey == "tracker_\(rec.id)" ? "checkmark" : "doc.on.doc"
                                            )
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)

                                        Button(english ? "Unmark" : "解除") {
                                            Task { await clearRemediationRecord(rec) }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                }
                                .padding(.vertical, 4)
                            }
                        } header: {
                            let filterPrefix = remediationTrackerTierFilter == "ALL" ? "" : "\(remediationTrackerTierFilter) "
                            HStack {
                                Text(english ? "Pending Remediation (\(pending.count))" : "対応待ち（\(pending.count)件）")
                                Spacer()
                                Button {
                                    copyTrackerRemediationRequest(
                                        records: pending,
                                        feedbackKey: "tracker_batch",
                                        tierFilter: remediationTrackerTierFilter
                                    )
                                } label: {
                                    Label(
                                        copiedRevocationKey == "tracker_batch"
                                            ? (english ? "Copied!" : "コピー済")
                                            : (english ? "Copy \(filterPrefix)Pending (\(pending.count))" : "\(filterPrefix)一括修正依頼をコピー (\(pending.count))"),
                                        systemImage: copiedRevocationKey == "tracker_batch" ? "checkmark" : "doc.on.doc"
                                    )
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                            }
                        }
                    }
                    if remediationTrackerStatusTab == "resolved" && !resolved.isEmpty {
                        Section(english ? "Not detected on rescan (\(resolved.count))" : "再スキャンで再検出なし（\(resolved.count)件）") {
                            ForEach(resolved) { rec in
                                HStack(alignment: .top, spacing: 10) {
                                    Image(systemName: "checkmark.circle.fill")
                                        .foregroundStyle(SemanticColors.role("successText"))
                                    if !rec.indexCode.isEmpty {
                                        Text(rec.indexCode)
                                            .uiFont(.caption2.monospaced().bold())
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(SemanticColors.role("successText").opacity(0.16), in: Capsule())
                                            .foregroundStyle(SemanticColors.role("successText"))
                                    }
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(localizedFindingTitle(rec.title)).uiFont(.subheadline.weight(.semibold)).lineLimit(2)
                                        Text("\(rec.repo) · \(rec.file)").uiFont(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                                        if let sha = rec.resolvedCommit, !sha.isEmpty {
                                            Text(english ? "Verified fixed at commit \(sha)" : "コミット \(sha) で解消を確認")
                                                .uiFont(.caption2)
                                                .foregroundStyle(SemanticColors.role("successText"))
                                        }
                                    }
                                    Spacer()
                                    Button(english ? "Dismiss" : "クリア") {
                                        Task { await clearRemediationRecord(rec) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                                .padding(.vertical, 4)
                            }
                        }
                    }
                }
            }
        }
        .padding(20)
        .frame(minWidth: 780, minHeight: 480)
    }

    private func copyTrackerRemediationRequest(records: [RemediationRequestRecord], feedbackKey: String, tierFilter: String = "ALL") {
        guard !records.isEmpty else { return }
        var enLines: [String] = []
        var jaLines: [String] = []
        for rec in records {
            let codeTag = rec.indexCode.isEmpty ? "[\(rec.tier)]" : "[\(rec.indexCode)]"
            let reqDateStr = formattedAnalysisDate(rec.requestedAt).map { String($0.prefix(10)) } ?? ""
            let elapsedEn = reqDateStr.isEmpty ? "\(rec.elapsedDays)d elapsed" : "requested \(reqDateStr), \(rec.elapsedDays)d elapsed"
            let elapsedJa = reqDateStr.isEmpty ? "\(rec.elapsedDays)日経過" : "\(reqDateStr) 依頼・\(rec.elapsedDays)日経過"
            enLines.append("- \(codeTag) `\(rec.repo)` · `\(rec.file)` (\(elapsedEn))\n  - \(rec.title)")
            jaLines.append("- \(codeTag) `\(rec.repo)` · `\(rec.file)`（\(elapsedJa)）\n  - \(rec.title)")
        }
        let tierPrefix = (tierFilter == "ALL" || tierFilter.isEmpty) ? "" : "[\(tierFilter)] "

        let text = """
        # 🛡️ \(tierPrefix)Security Remediation Follow-Up Request (\(records.count) pending item(s))

        Hi team, following up on the pending security remediation item(s) below. Could you please share the current status or fix them when you have a moment?

        \(enLines.joined(separator: "\n"))

        Please let us know once merged so we can verify resolution. Thank you!

        ---

        # 🛡️ \(tierPrefix)セキュリティ修正依頼 進捗確認・リマインド（対応待ち \(records.count)件）

        お疲れさまです！以下のセキュリティ指摘について、現在「対応待ち」となっております。ご対応状況のご共有または修正のご対応をお願いいたします。

        \(jaLines.joined(separator: "\n"))

        マージ完了しましたらご一報いただけると助かります。よろしくお願いいたします！
        """

        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copiedRevocationKey = feedbackKey
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) {
            if copiedRevocationKey == feedbackKey {
                copiedRevocationKey = nil
            }
        }
    }

    private func copyDrilldownFixPrompt(for groups: [DrilldownFindingGroup]) {
        guard !groups.isEmpty else { return }
        let totalCount = groups.reduce(0) { $0 + $1.items.count }

        func buildSection(isEnglish: Bool) -> [String] {
            var section: [String] = [
                isEnglish
                    ? "# 🛡️ Batch Security Remediation Request (\(totalCount) findings across \(groups.count) group(s))"
                    : "# 🛡️ セキュリティ指摘 一括修正依頼（\(groups.count)グループ / 計\(totalCount)件）",
                "",
                isEnglish
                    ? "Please review and remediate the following security findings without breaking existing behavior."
                    : "以下の同種・類似のセキュリティ指摘を確認し、既存の動作を壊さないようにまとめて対応してください。"
            ]
            for (idx, group) in groups.enumerated() {
                section.append("")
                section.append("## \(idx + 1). [\(group.tier)] \(group.title) (\(group.items.count)\(isEnglish ? " items" : "件") / \(group.repoCount)\(isEnglish ? " repo(s)" : "リポジトリ"))")
                if let reason = group.items.first(where: { !$0.reason.isEmpty })?.reason {
                    section.append("- **\(isEnglish ? "Priority Reason" : "優先理由")**: \(reason)")
                }
                section.append("- **\(isEnglish ? "Target Locations" : "対象箇所")**:")
                for item in group.items {
                    let loc = item.file.isEmpty ? item.title : item.file
                    let isInspectCmd = item.fixCommand.hasPrefix("sed -n") || item.fixCommand.hasPrefix("cat ")
                    let cmd = (item.fixCommand.isEmpty || isInspectCmd) ? "" : " (`\(item.fixCommand)`)"
                    let idxPrefix = item.indexCode.isEmpty ? "" : "`[\(item.indexCode)]` "
                    section.append("  - \(idxPrefix)`\(item.repoName)` · `\(loc)`\(cmd)")
                    let trimmedDesc = item.description.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !trimmedDesc.isEmpty && !trimmedDesc.hasPrefix("Verify the credential candidate") {
                        section.append("    - \(trimmedDesc)")
                    }
                }
                let checklist = remediationChecklist(for: group, isEnglish: isEnglish)
                if !checklist.isEmpty {
                    section.append("- **\(isEnglish ? "Action Checklist" : "対応のポイント")**:")
                    for (cIdx, step) in checklist.enumerated() {
                        section.append("  \(cIdx + 1). \(step)")
                    }
                }
            }
            return section
        }

        // Bilingual output for Slack engineering threads: English first, Japanese second.
        let lines = buildSection(isEnglish: true) + ["", "---", ""] + buildSection(isEnglish: false)
        let prompt = lines.joined(separator: "\n")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(prompt, forType: .string)

        let notice = english
            ? "Copied bilingual fix request (EN + JA · \(totalCount) items)"
            : "一括修正依頼（英語→日本語併記）をコピーしました（\(totalCount)件）"
        drilldownCopyNotice = notice
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) {
            if drilldownCopyNotice == notice {
                drilldownCopyNotice = nil
            }
        }
    }
}

private struct CrossCheckSideResult {
    let ok: Bool
    let provider: String
    let model: String
    let verdict: String
    let confidence: String
    let summary: String
    let action: String
}

private struct CrossCheckResponse {
    let mode: String
    let consensus: String
    let consensusLabel: String
    let note: String
    let codeContextLoaded: Bool
    let codeContextError: String
    let primary: CrossCheckSideResult?
    let secondary: CrossCheckSideResult?
}

private struct ThreatFeedFindingRef {
    let indexCode: String
    let tier: String
    let fingerprint: String
    let title: String
    let file: String
}

private struct ThreatFeedRepoMatch {
    let diagramId: String
    let repo: String
    let confirmedCve: Bool
    let evidence: String
    let findingRefs: [ThreatFeedFindingRef]
}

private struct ThreatFeedItem: Identifiable {
    let id: String
    let cve: String
    let source: String
    let product: String
    let title: String
    let published: String
    let url: String
    let matchStatus: String
    let priorityTier: String
    let matchedRepos: [ThreatFeedRepoMatch]
}

private struct RemediationRequestRecord: Identifiable {
    var id: String { fingerprint }
    let fingerprint: String
    let indexCode: String
    let repo: String
    let title: String
    let file: String
    let tier: String
    let status: String
    let requestedAt: String
    let resolvedAt: String?
    let resolvedCommit: String?
    let channel: String
    let note: String
    let issueUrl: String
    let elapsedDays: Int
    var diagramId: String = ""
    var description: String = ""
    var priorityReason: String = ""
    var fixCommand: String = ""
    var originalPriority: String = ""
    var verificationStatus: String = ""
    var verificationEvidence: [String] = []
    var nextVerificationStep: String = ""
    var reachabilityStatus: String = ""
    var owaspId: String = ""
    var owaspLabel: String = ""
    var owaspVersion: String = ""
    var verifiabilityStatus: String = "verifiable"
    var verifiabilityReason: String = ""
    var verifiabilityUnblock: String = ""
    var verificationState: String = ""
    var recoveryKind: String = ""
    var recoveryTool: String = ""
    var recoveryRoute: String = ""
    var repoUrl: String = ""

    var normalizedVerificationState: String {
        if !verificationState.isEmpty { return verificationState }
        if verifiabilityStatus == "permanent_unverifiable" { return "manual_review_needed" }
        if verifiabilityStatus == "temporary_unverifiable" { return "investigating" }
        return "verified"
    }

    var isUnverifiable: Bool {
        verifiabilityStatus == "permanent_unverifiable" || verifiabilityStatus == "temporary_unverifiable"
    }
}

private struct DashboardDrilldownFilter: Identifiable {
    let id = UUID()
    let tier: String?
    let title: String
}

private struct DrilldownFindingGroup: Identifiable {
    let id: String
    let tier: String
    let title: String
    let items: [DrilldownFindingItem]

    var repoCount: Int {
        Set(items.map(\.repoName)).count
    }

    var tierColor: Color {
        switch tier {
        case "P0": return Color(red: 0.92, green: 0.24, blue: 0.28)
        case "P1": return .orange
        case "P2": return .yellow
        default: return SemanticColors.role("infoText")
        }
    }
}

private struct RecoveryDiffSummary {
    let beforeUnverifiable: Int
    let becameVerifiable: Int
    let stillUnconfirmed: Int
    let notDetected: Int
    let executionFailed: Int
}

private struct DrilldownFindingItem: Identifiable {
    let id: String
    let diagramId: String
    let repoName: String
    let tier: String
    let title: String
    let file: String
    let reason: String
    let fingerprint: String
    var indexCode: String = ""
    var description: String = ""
    var fixCommand: String = ""
    var detectedAt: String = ""
    var isNew: Bool = false
    var originalPriority: String = ""
    var verificationStatus: String = ""
    var verificationEvidence: [String] = []
    var nextVerificationStep: String = ""
    var reachabilityStatus: String = ""
    var owaspId: String = ""
    var owaspLabel: String = ""
    var owaspVersion: String = ""
    var verifiabilityStatus: String = "verifiable"
    var verifiabilityReason: String = ""
    var verifiabilityUnblock: String = ""
    var verificationState: String = ""
    var recoveryKind: String = ""
    var recoveryTool: String = ""
    var recoveryRoute: String = ""
    var repoUrl: String = ""

    var normalizedVerificationState: String {
        if !verificationState.isEmpty { return verificationState }
        if verifiabilityStatus == "permanent_unverifiable" { return "manual_review_needed" }
        if verifiabilityStatus == "temporary_unverifiable" { return "investigating" }
        return "verified"
    }

    var isUnverifiable: Bool {
        verifiabilityStatus == "permanent_unverifiable" || verifiabilityStatus == "temporary_unverifiable"
    }

    var tierColor: Color {
        switch tier {
        case "P0": return Color(red: 0.92, green: 0.24, blue: 0.28)
        case "P1": return .orange
        case "P2": return .yellow
        default: return SemanticColors.role("infoText")
        }
    }
}

private struct FindingSnippetLine: Identifiable {
    let num: Int
    let text: String
    let isTarget: Bool
    var id: Int { num }
}

private struct FindingSnippetState {
    let loading: Bool
    let loaded: Bool
    let path: String
    let redacted: Bool
    let lines: [FindingSnippetLine]
    let error: String
}

private struct TierDeltaContext: Identifiable {
    let id = UUID()
    let tier: String
    let repo: String?
    let delta: Int
}

private struct AspmHistoryPoint: Identifiable {
    let id: String
    let timestamp: String
    let repo: String
    let riskScore: Int
    let repoRiskScore: Int
    let orgRiskScore: Int?
    let orgP0Count: Int?
    let orgP1Count: Int?
    let orgP2Count: Int?
    let orgP3Count: Int?
    let orgP01Pct: Double?
    let repoDelta: Int
    let p0Count: Int
    let p1Count: Int
    var p2Count: Int = 0
    var p3Count: Int = 0
    let newCount: Int
    let resolvedCount: Int

    var recurring: Int? = nil
    var parsedDate: Date? {
        if timestamp == "LIVE" { return Date() }
        guard !timestamp.isEmpty else { return nil }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = iso.date(from: timestamp) { return d }
        return ISO8601DateFormatter().date(from: timestamp)
    }

    var shortTimestamp: String {
        if timestamp == "LIVE" { return "現在" }
        guard let date = parsedDate else { return timestamp.isEmpty ? "-" : String(timestamp.prefix(16)) }
        let fmt = DateFormatter()
        fmt.dateFormat = "MM/dd HH:mm"
        return fmt.string(from: date)
    }
}

private enum RiskTrendRange: String, CaseIterable, Identifiable {
    case oneYear = "1y"
    case sixMonths = "6m"
    case threeMonths = "3m"
    case oneMonth = "1m"
    case twoWeeks = "2w"
    case oneWeek = "1w"
    case threeDays = "3d"
    case oneDay = "1d"

    var id: String { rawValue }

    var durationSeconds: TimeInterval {
        switch self {
        case .oneYear: return 365 * 86400
        case .sixMonths: return 180 * 86400
        case .threeMonths: return 90 * 86400
        case .oneMonth: return 30 * 86400
        case .twoWeeks: return 14 * 86400
        case .oneWeek: return 7 * 86400
        case .threeDays: return 3 * 86400
        case .oneDay: return 86400
        }
    }

    var axisDateFormat: String {
        switch self {
        case .oneYear, .sixMonths: return "yyyy/MM"
        case .threeMonths, .oneMonth, .twoWeeks, .oneWeek: return "MM/dd"
        case .threeDays, .oneDay: return "MM/dd HH:mm"
        }
    }

    func label(english: Bool) -> String {
        switch self {
        case .oneYear: return english ? "1Y" : "1年"
        case .sixMonths: return english ? "6M" : "6ヶ月"
        case .threeMonths: return english ? "3M" : "3ヶ月"
        case .oneMonth: return english ? "1M" : "1ヶ月"
        case .twoWeeks: return english ? "2W" : "2週間"
        case .oneWeek: return english ? "1W" : "1週間"
        case .threeDays: return english ? "3D" : "3日"
        case .oneDay: return english ? "1D" : "1日"
        }
    }
}

private struct AspmRepoItem: Identifiable {
    let id: String
    let repo: String
    let criticality: String
    let riskScore: Int
    let releaseGate: String
    let coverage: [String:String]
    let incomplete: Bool
    let sha: String
    let syncFailed: Bool
    let gateReasons: [String]
    let coverageCompact: String
    let p0: Int
    let p1: Int
    let p2: Int
    let p3: Int

    var gateEmoji: String {
        switch releaseGate {
        case "BLOCK": return "🔴"
        case "WARN": return "🟡"
        case "PASS": return "🟢"
        default: return "⚪"
        }
    }

    var gateColor: Color {
        switch releaseGate {
        case "BLOCK": return SemanticColors.role("dangerText")
        case "WARN": return SemanticColors.role("warningText")
        case "PASS": return SemanticColors.role("successText")
        default: return .secondary
        }
    }

    func criticalityLabel(english: Bool) -> String {
        switch criticality {
        case "tier1_prod": return english ? "Tier 1 (Prod)" : "Tier 1 (本番)"
        case "tier3_demo": return english ? "Tier 3 (Demo)" : "Tier 3 (デモ)"
        default: return english ? "Tier 2 (Internal)" : "Tier 2 (社内)"
        }
    }
}

extension Notification.Name {
    static let repoAudtExportPdf = Notification.Name("RepoAUDTExportPdfNotification")
}

private final class PdfWebViewRenderer: NSObject, WKNavigationDelegate {
    private var webView: WKWebView?
    private var completion: ((Result<Data, Error>) -> Void)?
    private var selfRetain: PdfWebViewRenderer?

    func render(html: String, completion: @escaping (Result<Data, Error>) -> Void) {
        self.selfRetain = self
        self.completion = completion
        let config = WKWebViewConfiguration()
        let wv = WKWebView(frame: NSRect(x: 0, y: 0, width: 794, height: 1123), configuration: config)
        wv.navigationDelegate = self
        self.webView = wv
        wv.loadHTMLString(html, baseURL: nil)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        let pdfConfig = WKPDFConfiguration()
        pdfConfig.rect = CGRect(x: 0, y: 0, width: 595.28, height: 841.89)
        webView.createPDF(configuration: pdfConfig) { [weak self] result in
            guard let self else { return }
            let cb = self.completion
            self.completion = nil
            self.webView = nil
            self.selfRetain = nil
            cb?(result)
        }
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        finishWithError(error)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        finishWithError(error)
    }

    private func finishWithError(_ error: Error) {
        let cb = completion
        completion = nil
        webView = nil
        selfRetain = nil
        cb?(.failure(error))
    }
}
