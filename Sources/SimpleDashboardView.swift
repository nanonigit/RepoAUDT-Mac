import AppKit
import SwiftUI

// MARK: - Data Models (Decoupled from WorkspaceView private structs)

struct SimpleRepoSummary: Identifiable, Hashable {
    let id: String
    let name: String
    let releaseGate: String
    let p0: Int
    let p1: Int
    let p2: Int
    let p3: Int
}

struct SimpleActionFinding: Identifiable, Hashable {
    let id: String
    let diagramId: String
    let repoName: String
    let tier: String // "P0" or "P1"
    let title: String
    let file: String
    let category: String
    let ruleId: String
    let reason: String
    let fingerprint: String
    let indexCode: String
    let isRequested: Bool
}

struct SimpleDashboardSnapshot {
    let repos: [SimpleRepoSummary]
    let actionableFindings: [SimpleActionFinding]
    let remediationRequestedCount: Int
    let remediationOverdueCount: Int
    let remediationResolvedCount: Int
    let latestCheckedLabel: String
    let isChecking: Bool
    let isBusyAnalyzing: Bool
}

struct SimpleDashboardActions {
    let onCheckLatest: () -> Void
    let onAddRepository: () -> Void
    let onOpenReportStudio: () -> Void
    let onCopyAndRequestGroup: (_ findings: [SimpleActionFinding], _ friendlyCategoryJa: String, _ friendlyCategoryEn: String) async -> Void
    let onOpenDetails: (_ tier: String, _ repoId: String?, _ title: String) -> Void
    let onOpenTracker: () -> Void
}

// MARK: - Plain-Language Category Classifier

private enum SimpleIssueCategory: String, CaseIterable {
    case secret
    case dependency
    case ci
    case code
    case other

    var icon: String {
        switch self {
        case .secret: return "🔑"
        case .dependency: return "📦"
        case .ci: return "⚙️"
        case .code: return "🛡️"
        case .other: return "⚠️"
        }
    }

    func title(english: Bool) -> String {
        switch self {
        case .secret:
            return english ? "Hardcoded credentials or private keys detected in source code" : "パスワード・鍵がコードに残っています"
        case .dependency:
            return english ? "Known security vulnerabilities detected in outdated dependencies" : "古い部品に危険な弱点が見つかりました"
        case .ci:
            return english ? "Risky configuration detected in CI/CD workflow automation" : "自動処理（CI）の設定に危険があります"
        case .code:
            return english ? "Potential security vulnerability detected in application source code" : "アプリのコードに攻撃されやすい箇所があります"
        case .other:
            return english ? "Security issue requiring engineering review" : "セキュリティ上の確認が必要です"
        }
    }

    func impact(english: Bool) -> String {
        switch self {
        case .secret:
            return english
                ? "If left unattended, outsiders could misuse your accounts or data."
                : "放置すると第三者にサービスやデータを不正利用される恐れがあります。"
        case .dependency:
            return english
                ? "Attackers could target your system using publicly known methods."
                : "既知の攻撃手法でシステムを狙われる可能性があります。"
        case .ci:
            return english
                ? "Untrusted code could run automatically during builds or releases."
                : "悪意あるコードが自動実行されるリスクがあります。"
        case .code:
            return english
                ? "This could lead to data leaks or unauthorized screen takeover."
                : "情報漏洩や画面乗っ取りにつながる可能性があります。"
        case .other:
            return english
                ? "Reviewing this early helps prevent unexpected security incidents."
                : "放置すると予期せぬセキュリティ事故につながる恐れがあります。"
        }
    }

    static func classify(_ finding: SimpleActionFinding) -> SimpleIssueCategory {
        let blob = "\(finding.title) \(finding.category) \(finding.ruleId) \(finding.file)".lowercased()
        if blob.contains("シークレット") || blob.contains("gitleaks") || blob.contains("secret")
            || blob.contains("api key") || blob.contains("api-key") || blob.contains("private key")
            || blob.contains("credential") || blob.contains(".env") || blob.contains("認証ファイル")
            || blob.contains("token") || blob.contains("trufflehog") {
            return .secret
        }
        if blob.contains("osv") || blob.contains("trivy") || blob.contains("eol")
            || blob.contains("依存関係") || blob.contains("package.json") || blob.contains("requirements.txt")
            || blob.contains("yarn.lock") || blob.contains("package-lock") || blob.contains("sca")
            || blob.contains("dependencies") {
            return .dependency
        }
        if blob.contains("github actions") || blob.contains("workflow") || blob.contains(".github/")
            || blob.contains("zizmor") || blob.contains("actionlint") || blob.contains("シェルインジェクション")
            || blob.contains("ci/cd") || blob.contains("cicd") {
            return .ci
        }
        if blob.contains("codeql") || blob.contains("semgrep") || blob.contains("xss")
            || blob.contains("ssrf") || blob.contains("sqli") || blob.contains("sql injection")
            || blob.contains("path-injection") || blob.contains("dangerouslysetinnerhtml")
            || blob.contains("sast") || blob.contains("request-forgery") || blob.contains("injection") {
            return .code
        }
        return .other
    }
}

private struct SimpleActionCardGroup: Identifiable {
    let id: String
    let repoId: String
    let repoName: String
    let category: SimpleIssueCategory
    let isUrgent: Bool // true = 今すぐ対応 (P0), false = 早めに確認 (P1)
    let findings: [SimpleActionFinding]

    var allRequested: Bool {
        !findings.isEmpty && findings.allSatisfy(\.isRequested)
    }
}

// MARK: - Simple Dashboard View

struct SimpleDashboardView: View {
    let snapshot: SimpleDashboardSnapshot
    let english: Bool
    let actions: SimpleDashboardActions

    @State private var selectedRepoId: String = "__ALL__"
    @State private var showAllActionCards = false
    @State private var copyToastMessage: String?
    @State private var copyingCardId: String?

    private func t(_ ja: String, _ en: String) -> String { english ? en : ja }

    private var filteredRepos: [SimpleRepoSummary] {
        if selectedRepoId == "__ALL__" { return snapshot.repos }
        return snapshot.repos.filter { $0.id == selectedRepoId }
    }

    private var filteredFindings: [SimpleActionFinding] {
        if selectedRepoId == "__ALL__" { return snapshot.actionableFindings }
        return snapshot.actionableFindings.filter { $0.diagramId == selectedRepoId }
    }

    private var urgentCount: Int { filteredRepos.reduce(0) { $0 + $1.p0 } }
    private var soonCount: Int { filteredRepos.reduce(0) { $0 + $1.p1 } }
    private var laterCount: Int { filteredRepos.reduce(0) { $0 + $1.p2 + $1.p3 } }

    private var okReposCount: Int { filteredRepos.filter { $0.releaseGate == "PASS" }.count }
    private var checkReposCount: Int { filteredRepos.filter { !["PASS","BLOCK"].contains($0.releaseGate) }.count }
    private var ngReposCount: Int { filteredRepos.filter { $0.releaseGate == "BLOCK" }.count }

    private var actionCardGroups: [SimpleActionCardGroup] {
        var buckets: [String: [SimpleActionFinding]] = [:]
        var meta: [String: (repoId: String, repoName: String, cat: SimpleIssueCategory)] = [:]

        for f in filteredFindings {
            let cat = SimpleIssueCategory.classify(f)
            let isUrg = f.tier.uppercased() == "P0"
            let key = "\(f.diagramId)|\(cat.rawValue)|\(isUrg ? "0" : "1")"
            if buckets[key] == nil {
                buckets[key] = []
                meta[key] = (f.diagramId, f.repoName, cat)
            }
            buckets[key]?.append(f)
        }

        return buckets.compactMap { key, list in
            guard let m = meta[key], !list.isEmpty else { return nil }
            let isUrg = list.contains { $0.tier.uppercased() == "P0" }
            return SimpleActionCardGroup(
                id: key,
                repoId: m.repoId,
                repoName: m.repoName,
                category: m.cat,
                isUrgent: isUrg,
                findings: list
            )
        }.sorted { lhs, rhs in
            if lhs.isUrgent != rhs.isUrgent { return lhs.isUrgent }
            if lhs.allRequested != rhs.allRequested { return !lhs.allRequested }
            if lhs.findings.count != rhs.findings.count { return lhs.findings.count > rhs.findings.count }
            return lhs.repoName < rhs.repoName
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            trafficLightBlock
            summaryBlock
            actionListBlock
        }
        .overlay(alignment: .bottom) {
            if let toast = copyToastMessage {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                    Text(toast)
                }
                .uiFont(.caption.weight(.semibold))
                .foregroundStyle(SemanticColors.role("successText"))
                .padding(.horizontal, 16)
                .padding(.vertical, 9)
                .background(.ultraThinMaterial, in: Capsule())
                .overlay(Capsule().stroke(SemanticColors.role("successText").opacity(0.45), lineWidth: 1))
                .shadow(color: .black.opacity(0.25), radius: 8, y: 3)
                .padding(.bottom, 12)
                .allowsHitTesting(false)
                .transition(.opacity)
            }
        }
        .animation(.easeInOut(duration: 0.18), value: copyToastMessage)
    }

    // MARK: - Block 1: Traffic Light Status & 3 Main Buttons

    private var trafficLightBlock: some View {
        let statusColor: Color
        let statusIcon: String
        let statusHeadline: String
        let statusSubtext: String

        if urgentCount > 0 {
            statusColor = Color(red: 0.92, green: 0.24, blue: 0.28)
            statusIcon = "exclamationmark.octagon.fill"
            statusHeadline = t("今すぐ対応が必要な問題があります（\(urgentCount)件）",
                               "Immediate action needed (\(urgentCount) items)")
            statusSubtext = soonCount > 0
                ? t("ほかに早めに確認したい項目が \(soonCount) 件、後回しでOKな項目が \(laterCount) 件あります。",
                    "Also \(soonCount) items to review soon and \(laterCount) low-priority items.")
                : t("下の「エンジニアへの依頼文をコピー」から担当者に共有してください。",
                    "Use the copy button below to share details with your engineer.")
        } else if soonCount > 0 {
            statusColor = .orange
            statusIcon = "exclamationmark.triangle.fill"
            statusHeadline = t("早めに確認したい項目があります（\(soonCount)件）",
                               "Items to review soon (\(soonCount) items)")
            statusSubtext = t("緊急の問題はありません。下のカードから担当者へ確認を依頼できます（後回しでOK: \(laterCount)件）。",
                              "No urgent issues. You can share items below with your team (\(laterCount) can wait).")
        } else if checkReposCount > 0 || filteredRepos.isEmpty {
            statusColor = .secondary
            statusIcon = "questionmark.circle"
            statusHeadline = t("判定保留","Review needed")
            statusSubtext = t("監査の実行状況を確認してください。","Check audit coverage.")
        } else {
            statusColor = SemanticColors.role("successText")
            statusIcon = "checkmark.shield.fill"
            statusHeadline = t("緊急の指摘は検出されていません",
                               "No urgent issues detected")
            statusSubtext = laterCount > 0
                ? t("今すぐ対応や早めの確認が必要な項目は0件です（後回しでOKな軽微項目のみ \(laterCount) 件）。",
                    "Zero urgent or high-priority issues (\(laterCount) minor items can wait).")
                : t("すべての対象リポジトリで大きな問題は見つかっていません。",
                    "No major issues found across your repositories.")
        }

        return VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: statusIcon)
                    .uiFont(.system(size: 34))
                    .foregroundStyle(statusColor)
                    .padding(.top, 2)

                VStack(alignment: .leading, spacing: 6) {
                    Text(statusHeadline)
                        .uiFont(.title3.bold())
                        .foregroundStyle(.primary)
                    Text(statusSubtext)
                        .uiFont(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
            }

            HStack(spacing: 12) {
                HStack(spacing: 6) {
                    Text(t("見る対象:", "Repository:"))
                        .uiFont(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Picker("", selection: $selectedRepoId) {
                        Text(t("すべて（\(snapshot.repos.count)件）", "All (\(snapshot.repos.count))"))
                            .tag("__ALL__")
                        ForEach(snapshot.repos.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }) { r in
                            let short = r.name.components(separatedBy: "/").last ?? r.name
                            Text(short).tag(r.id)
                        }
                    }
                    .labelsHidden()
                    .frame(minWidth: 160, maxWidth: 240)
                }

                if !snapshot.latestCheckedLabel.isEmpty {
                    Text(t("最終チェック: \(snapshot.latestCheckedLabel)", "Last checked: \(snapshot.latestCheckedLabel)"))
                        .uiFont(.caption.monospacedDigit())
                        .foregroundStyle(.tertiary)
                }
                Spacer()
            }

            Divider()

            HStack(spacing: 12) {
                Button {
                    actions.onCheckLatest()
                } label: {
                    HStack(spacing: 7) {
                        if snapshot.isChecking || snapshot.isBusyAnalyzing {
                            ProgressView().controlSize(.small)
                            Text(t("チェック中…", "Checking…"))
                        } else {
                            Image(systemName: "arrow.clockwise.circle.fill")
                            Text(t("最新をチェック", "Check Latest"))
                        }
                    }
                    .uiFont(.callout.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)
                .disabled(snapshot.isChecking || snapshot.isBusyAnalyzing)

                Button {
                    actions.onAddRepository()
                } label: {
                    HStack(spacing: 7) {
                        Image(systemName: "plus.circle.fill")
                        Text(t("リポジトリを追加", "Add Repository"))
                    }
                    .uiFont(.callout.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                }
                .buttonStyle(.bordered)

                Button {
                    actions.onOpenReportStudio()
                } label: {
                    HStack(spacing: 7) {
                        Image(systemName: "doc.richtext.fill")
                        Text(t("レポート（PDF）を作る", "Create Report (PDF)"))
                    }
                    .uiFont(.callout.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                }
                .buttonStyle(.bordered)
            }
        }
        .padding(20)
        .background(statusColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 14))
        .overlay(
            RoundedRectangle(cornerRadius: 14)
                .stroke(statusColor.opacity(0.35), lineWidth: 1.2)
        )
    }

    // MARK: - Block 2: Action Cards ("今すぐエンジニアに依頼するもの")

    private var actionListBlock: some View {
        let groups = actionCardGroups
        let visibleGroups = showAllActionCards ? groups : Array(groups.prefix(6))

        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(t("今すぐエンジニアに依頼するもの", "Items to Share with Engineers"))
                    .uiFont(.headline)
                if !groups.isEmpty {
                    Text(t("\(groups.count) 件のまとまり", "\(groups.count) groups"))
                        .uiFont(.caption.monospacedDigit())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.14), in: Capsule())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if groups.count > 6 {
                    Button(showAllActionCards ? t("折りたたむ", "Show Less") : t("すべて見る（\(groups.count)件）", "Show All (\(groups.count))")) {
                        withAnimation(.easeInOut(duration: 0.16)) {
                            showAllActionCards.toggle()
                        }
                    }
                    .buttonStyle(.link)
                    .uiFont(.caption)
                }
            }

            if groups.isEmpty {
                HStack(spacing: 12) {
                    Image(systemName: "checkmark.circle.fill")
                        .uiFont(.title2)
                        .foregroundStyle(SemanticColors.role("successText"))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(t("今すぐ対応・早めの確認が必要な項目はありません", "Nothing urgent to request right now"))
                            .uiFont(.subheadline.weight(.semibold))
                        Text(t("検査範囲と未確認項目も確認してください。", "Review coverage and pending checks."))
                            .uiFont(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(18)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(.separator.opacity(0.45)))
            } else {
                VStack(spacing: 10) {
                    ForEach(visibleGroups) { group in
                        simpleActionCard(group)
                    }
                }
            }
        }
    }

    private func simpleActionCard(_ group: SimpleActionCardGroup) -> some View {
        let urgencyColor: Color = group.isUrgent ? Color(red: 0.92, green: 0.24, blue: 0.28) : .orange
        let urgencyLabel = group.isUrgent
            ? t("🔴 今すぐ対応（緊急）", "🔴 Urgent")
            : t("🟡 早めに確認（重要）", "🟡 Review Soon")
        let shortRepo = group.repoName.components(separatedBy: "/").last ?? group.repoName
        let isCopying = copyingCardId == group.id

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text(urgencyLabel)
                    .uiFont(.caption.bold())
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(urgencyColor.opacity(0.16), in: Capsule())
                    .foregroundStyle(urgencyColor)

                Text(shortRepo)
                    .uiFont(.caption.weight(.semibold))
                    .foregroundStyle(.primary)

                Text(t("・\(group.findings.count)箇所", "· \(group.findings.count) items"))
                    .uiFont(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)

                if group.allRequested {
                    Text(t("依頼済み", "Requested"))
                        .uiFont(.caption2.bold())
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(SemanticColors.role("infoText").opacity(0.16), in: Capsule())
                        .foregroundStyle(SemanticColors.role("infoText"))
                }

                Spacer()

                Button(t("くわしく見る", "Details")) {
                    let tier = group.isUrgent ? "P0" : "P1"
                    let title = "\(shortRepo) — \(group.isUrgent ? t("今すぐ対応（緊急）", "Urgent") : t("早めに確認（重要）", "Review Soon"))"
                    actions.onOpenDetails(tier, group.repoId, title)
                }
                .buttonStyle(.link)
                .uiFont(.caption)
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("\(group.category.icon) \(group.category.title(english: english))")
                    .uiFont(.subheadline.bold())
                    .foregroundStyle(.primary)
                Text(group.category.impact(english: english))
                    .uiFont(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Button {
                    guard copyingCardId == nil else { return }
                    copyingCardId = group.id
                    Task {
                        await actions.onCopyAndRequestGroup(
                            group.findings,
                            group.category.title(english: false),
                            group.category.title(english: true)
                        )
                        await MainActor.run {
                            copyingCardId = nil
                            let msg = t("エンジニアへの依頼文をコピーし、依頼済みに記録しました（\(group.findings.count)件）",
                                        "Copied request message and marked \(group.findings.count) items as requested")
                            copyToastMessage = msg
                            DispatchQueue.main.asyncAfter(deadline: .now() + 3.0) {
                                if copyToastMessage == msg { copyToastMessage = nil }
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 6) {
                        if isCopying {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "doc.on.doc.fill")
                        }
                        Text(t("エンジニアへの依頼文をコピー", "Copy Request for Engineer"))
                    }
                    .uiFont(.caption.weight(.semibold))
                }
                .buttonStyle(.borderedProminent)
                .tint(group.isUrgent ? urgencyColor : .accentColor)
                .controlSize(.regular)
                .disabled(isCopying)

                Spacer()
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(group.isUrgent ? urgencyColor.opacity(0.35) : Color.secondary.opacity(0.22), lineWidth: 1)
        )
    }

    // MARK: - Block 3: Requested / Resolved Summary

    private var summaryBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(t("依頼中・解決済みの状況", "Request & Resolution Summary"))
                .uiFont(.headline)

            HStack(spacing: 12) {
                simpleSummaryCard(
                    title: t("依頼中（対応待ち）", "In Progress (Requested)"),
                    value: t("\(snapshot.remediationRequestedCount) 件", "\(snapshot.remediationRequestedCount)"),
                    subtext: snapshot.remediationOverdueCount > 0
                        ? t("うち \(snapshot.remediationOverdueCount) 件は3日以上経過", "\(snapshot.remediationOverdueCount) waiting 3+ days")
                        : t("クリックして進捗を確認", "Click to check status"),
                    valueColor: snapshot.remediationRequestedCount > 0 ? SemanticColors.role("infoText") : .primary,
                    subtextColor: snapshot.remediationOverdueCount > 0 ? .orange : .secondary
                ) {
                    actions.onOpenTracker()
                }

                simpleSummaryCard(
                    title: t("修正確認済み", "Verified Fixed"),
                    value: t("\(snapshot.remediationResolvedCount) 件", "\(snapshot.remediationResolvedCount)"),
                    subtext: t("再チェックで解消を確認済み", "Confirmed resolved on rescan"),
                    valueColor: SemanticColors.role("successText"),
                    subtextColor: .secondary
                ) {
                    actions.onOpenTracker()
                }

                simpleSummaryCard(
                    title: t("対象リポジトリ", "Repositories"),
                    value: t("\(filteredRepos.count) 件", "\(filteredRepos.count)"),
                    subtext: t("基準内 \(okReposCount) / 要確認 \(checkReposCount) / 公開NG \(ngReposCount)",
                               "OK \(okReposCount) / Check \(checkReposCount) / Blocked \(ngReposCount)"),
                    valueColor: .primary,
                    subtextColor: ngReposCount > 0 ? Color(red: 0.92, green: 0.24, blue: 0.28) : .secondary
                ) {
                    actions.onOpenTracker()
                }
            }
        }
    }

    private func simpleSummaryCard(
        title: String,
        value: String,
        subtext: String,
        valueColor: Color,
        subtextColor: Color,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text(title)
                        .uiFont(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Image(systemName: "chevron.right")
                        .uiFont(.caption2)
                        .foregroundStyle(.tertiary)
                }
                Text(value)
                    .uiFont(.title2.bold().monospacedDigit())
                    .foregroundStyle(valueColor)
                Text(subtext)
                    .uiFont(.caption2.monospacedDigit())
                    .foregroundStyle(subtextColor)
                    .lineLimit(1)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(.separator.opacity(0.45)))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { h in h ? NSCursor.pointingHand.push() : NSCursor.pop() }
    }
}
