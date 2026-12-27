import AppKit
import PDFKit
import SwiftUI
import UniformTypeIdentifiers
import WebKit

struct ClientReportFindingDraft: Identifiable, Hashable {
    var id: String { findingId }
    var findingId: String
    var fingerprint: String
    var title: String
    var location: String
    var machinePriority: String
    var verificationStatus: String
    var advisory: String
    var customerSeverity: String
    var reviewStatus: String
    var evidenceId: String
    var impact: String
    var remediation: String
    var completionCriteria: String
    var owner: String
    var dueDate: String
    var decisionReason: String

    init?(dict: [String: Any]) {
        guard let fid = dict["finding_id"] as? String, !fid.isEmpty else { return nil }
        self.findingId = fid
        self.fingerprint = (dict["fingerprint"] as? String) ?? ""
        self.title = (dict["title"] as? String) ?? ""
        self.location = (dict["location"] as? String) ?? ""
        self.machinePriority = (dict["machine_priority"] as? String) ?? "P2"
        self.verificationStatus = (dict["verification_status"] as? String) ?? ""
        self.advisory = (dict["advisory"] as? String) ?? ""
        self.customerSeverity = (dict["customer_severity"] as? String) ?? "unset"
        self.reviewStatus = (dict["review_status"] as? String) ?? "pending"
        self.evidenceId = (dict["evidence_id"] as? String) ?? ""
        self.impact = (dict["impact"] as? String) ?? ""
        self.remediation = (dict["remediation"] as? String) ?? ""
        self.completionCriteria = (dict["completion_criteria"] as? String) ?? ""
        self.owner = (dict["owner"] as? String) ?? ""
        self.dueDate = (dict["due_date"] as? String) ?? ""
        self.decisionReason = (dict["decision_reason"] as? String) ?? ""
    }

    func toPayload() -> [String: Any] {
        [
            "finding_id": findingId,
            "customer_severity": customerSeverity,
            "review_status": reviewStatus,
            "evidence_id": evidenceId,
            "impact": impact,
            "remediation": remediation,
            "completion_criteria": completionCriteria,
            "owner": owner,
            "due_date": dueDate,
            "decision_reason": decisionReason,
        ]
    }
}

struct ClientReportStudioView: View {
    let port: Int
    let english: Bool
    let repoNames: [String]
    let initialRepo: String
    let onClose: () -> Void

    enum ReportMode: String, CaseIterable {
        case single
        case portfolio
    }

    enum SingleTab: String, CaseIterable {
        case metadata
        case findings
        case preflight
        case preview
    }

    @State private var mode: ReportMode
    @State private var selectedRepo: String
    @State private var singleTab: SingleTab = .metadata

    // Single-repo draft fields
    @State private var reportId: String = ""
    @State private var repoId: String = ""
    @State private var auditSha: String = ""
    @State private var branchRef: String = ""
    @State private var clientName: String = ""
    @State private var documentId: String = ""
    @State private var version: String = "1.0"
    @State private var recipient: String = ""
    @State private var handlingClassification: String = ""
    @State private var reviewPeriod: String = ""
    @State private var author: String = ""
    @State private var reviewer: String = ""
    @State private var executiveConclusion: String = ""
    @State private var scopeText: String = ""
    @State private var methodsText: String = ""
    @State private var limitationsText: String = ""

    @State private var preScopeConfirmed = false
    @State private var preCountsChecked = false
    @State private var preNoSensitiveData = false
    @State private var preDeliveryRouteConfirmed = false

    @State private var findings: [ClientReportFindingDraft] = []
    @State private var selectedFindingId: String? = nil
    @State private var tierFilter: String = "ALL"
    @State private var applyRecommendedStatuses = true

    // Portfolio & Font fields
    @State private var portfolioFinal = false
    @State private var fontPreset: String = "biz_gothic"
    @State private var reportLang: String
    @State private var previewPages: [String] = []
    @State private var previewPageIndex: Int = 0
    @State private var previewLoading: Bool = false
    @State private var showPortfolioPreview: Bool = false

    // Status & Readiness
    @State private var isLoading = false
    @State private var isBusy = false
    @State private var statusBanner: String? = nil
    @State private var isErrorBanner = false
    @State private var readinessReady = false
    @State private var readinessErrors: [String] = []

    init(port: Int, english: Bool, repoNames: [String], initialRepo: String, onClose: @escaping () -> Void) {
        self.port = port
        self.english = english
        self.repoNames = repoNames
        self.initialRepo = initialRepo
        self.onClose = onClose
        let chosen = !initialRepo.isEmpty ? initialRepo : (repoNames.first ?? "")
        _selectedRepo = State(initialValue: chosen)
        _mode = State(initialValue: initialRepo.isEmpty ? .portfolio : .single)
        _reportLang = State(initialValue: english ? "en" : "ja")
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()
            if let banner = statusBanner {
                HStack(spacing: 8) {
                    Image(systemName: isErrorBanner ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(isErrorBanner ? .red : .green)
                    Text(banner)
                        .uiFont(.caption)
                        .foregroundStyle(.primary)
                        .textSelection(.enabled)
                    Spacer()
                    Button { statusBanner = nil } label: {
                        Image(systemName: "xmark")
                            .uiFont(.caption2)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background((isErrorBanner ? Color.red : Color.green).opacity(0.1))
                Divider()
            }

            if mode == .portfolio {
                portfolioModeBody
            } else {
                singleModeBody
            }
        }
        .frame(minWidth: 920, minHeight: 680)
        .onAppear {
            if handlingClassification.isEmpty {
                handlingClassification = english ? "CONFIDENTIAL — Restricted Distribution" : "社外秘（関係者限り）"
            }
            if mode == .single && !selectedRepo.isEmpty {
                Task { await loadSingleDraft(repo: selectedRepo) }
            }
        }
        .onChange(of: mode) { _, newMode in
            previewPages = []
            previewPageIndex = 0
            showPortfolioPreview = false
            if newMode == .single && reportId.isEmpty && !selectedRepo.isEmpty {
                Task { await loadSingleDraft(repo: selectedRepo) }
            }
        }
        .onChange(of: fontPreset) { _, _ in
            if mode == .single && singleTab == .preview {
                Task { await loadSinglePreview() }
            } else if mode == .portfolio && showPortfolioPreview {
                Task { await loadPortfolioPreview() }
            }
        }
        .onChange(of: reportLang) { _, _ in
            if mode == .single && singleTab == .preview {
                Task { await loadSinglePreview() }
            } else if mode == .portfolio && showPortfolioPreview {
                Task { await loadPortfolioPreview() }
            }
        }
        .onChange(of: singleTab) { _, newTab in
            if newTab == .preview {
                Task { await loadSinglePreview() }
            }
        }
    }

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(english ? "Client Security Audit Report Studio" : "顧客提出用 セキュリティ監査レポート作成")
                        .uiFont(.headline)
                        .lineLimit(1)
                    Text(english ? "Veteran-auditor structured PDF with pinned commit SHA, human verification gates, and zero secret leaks." : "監査コミットSHA固定・人手レビュー判定・秘密情報完全マスク対応の顧客提出用PDF作成")
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 12)
                Button(english ? "Close" : "閉じる") { onClose() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }

            HStack(spacing: 12) {
                Picker("", selection: $mode) {
                    Text(english ? "Single Repository" : "単一リポジトリ（詳細版）").tag(ReportMode.single)
                    Text(english ? "Portfolio (\(repoNames.count) Repos)" : "全リポジトリ横断（\(repoNames.count)件）").tag(ReportMode.portfolio)
                }
                .pickerStyle(.segmented)
                .fixedSize()

                Picker("", selection: $reportLang) {
                    Text("日本語").tag("ja")
                    Text("English").tag("en")
                }
                .pickerStyle(.segmented)
                .fixedSize()
                .help(english ? "Report output language" : "報告書の出力言語（日本語 / English）")

                Picker("", selection: $fontPreset) {
                    Text(english ? "BIZ UDGothic" : "BIZ UDゴシック（官公庁・定番）").tag("biz_gothic")
                    Text(english ? "Meiryo" : "メイリオ（監査法人・SIer）").tag("meiryo")
                    Text(english ? "BIZ UDMincho" : "BIZ UD明朝（公文書風）").tag("biz_mincho")
                }
                .labelsHidden()
                .frame(width: 220)
                .help(english ? "PDF typography preset" : "出力PDFの書体を選択")

                Spacer(minLength: 0)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    // MARK: - Portfolio Mode

    private var portfolioModeBody: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                GroupBox(english ? "Portfolio Report Cover & Metadata" : "ポートフォリオ報告書 表紙・メタ情報") {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 12) {
                            labeledField(english ? "Client Name" : "顧客名（〇〇株式会社 等）", text: $clientName)
                            labeledField(english ? "Recipient" : "提出先（部署・ご担当者名）", text: $recipient)
                        }
                        HStack(spacing: 12) {
                            labeledField(english ? "Classification" : "取扱区分", text: $handlingClassification)
                            labeledField(english ? "Document ID (blank = auto)" : "文書ID（空欄で自動採番）", text: $documentId)
                        }
                        HStack(spacing: 12) {
                            labeledField(english ? "Author" : "作成者", text: $author)
                            labeledField(english ? "Reviewer" : "確認者", text: $reviewer)
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            Text(english ? "Executive Conclusion (leave blank to auto-generate factual summary)" : "エグゼクティブ結論（空欄の場合は監査実績から自動生成）")
                                .uiFont(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            TextEditor(text: $executiveConclusion)
                                .uiFont(.body)
                                .frame(height: 96)
                                .overlay(RoundedRectangle(cornerRadius: 6).stroke(.separator))
                        }
                        Toggle(
                            english ? "Label as Delivery Copy (uncheck for Draft)" : "正式提出版としてラベル付け（オフで「提出前確認用ドラフト」）",
                            isOn: $portfolioFinal
                        )
                        .uiFont(.caption)
                    }
                    .padding(10)
                }

                GroupBox(english ? "Included Sections" : "出力される報告書構成") {
                    VStack(alignment: .leading, spacing: 6) {
                        Label(english ? "Cover Page (Client, Scope, Classification, Disclaimer)" : "表紙（顧客名・提出先・対象リポジトリ数・取扱区分・免責注記）", systemImage: "doc.plaintext")
                        Label(english ? "1. Portfolio Executive Summary (KPIs, Risk Bar, Queue Breakdown)" : "第1章：エグゼクティブサマリー（P0〜P3 KPI・分布バー・対応キュー内訳・集計透明性）", systemImage: "chart.bar.doc.horizontal")
                        Label(english ? "2. Repository Risk Matrix (All \(repoNames.count) Repositories with Commit SHAs)" : "第2章：リポジトリ別リスクマトリクス（全 \(repoNames.count) リポジトリ・SHA・テスト候補分別）", systemImage: "tablecells")
                        Label(english ? "3. P0 / P1 Priority Highlights (Secret values, code excerpts & commands omitted)" : "第3章：P0 / P1 優先対応ハイライト（秘密値・生コード・コマンド完全非掲載）", systemImage: "shield.lefthalf.filled")
                    }
                    .uiFont(.caption)
                    .padding(10)
                }

                HStack {
                    Button {
                        showPortfolioPreview.toggle()
                        if showPortfolioPreview {
                            Task { await loadPortfolioPreview() }
                        }
                    } label: {
                        Label(
                            showPortfolioPreview
                                ? (english ? "Hide Preview" : "プレビューを閉じる")
                                : (english ? "Live Preview" : "書体・レイアウトをプレビュー"),
                            systemImage: "eye"
                        )
                    }
                    .buttonStyle(.bordered)
                    .disabled(isBusy || repoNames.isEmpty)

                    Spacer()
                    Button {
                        Task { await exportPortfolioPdf() }
                    } label: {
                        if isBusy {
                            ProgressView().controlSize(.small)
                        } else {
                            Label(
                                english ? "Export Portfolio Executive PDF" : "全リポジトリ横断 PDF報告書を出力",
                                systemImage: "doc.richtext"
                            )
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isBusy || repoNames.isEmpty)
                }

                if showPortfolioPreview {
                    previewCanvasSection(refreshAction: { Task { await loadPortfolioPreview() } })
                        .frame(height: 540)
                }
            }
            .padding(16)
        }
    }

    // MARK: - Single Repository Mode

    private var singleModeBody: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Text(english ? "Repository:" : "対象リポジトリ:")
                    .uiFont(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Picker("", selection: $selectedRepo) {
                    ForEach(repoNames, id: \.self) { name in
                        Text(name).tag(name)
                    }
                }
                .labelsHidden()
                .frame(maxWidth: 320)
                .onChange(of: selectedRepo) { _, newVal in
                    if !newVal.isEmpty {
                        Task { await loadSingleDraft(repo: newVal) }
                    }
                }

                if !auditSha.isEmpty {
                    Text("SHA: \(String(auditSha.prefix(10)))")
                        .uiFont(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Toggle(english ? "Apply recommended statuses" : "推奨判定も一括適用", isOn: $applyRecommendedStatuses)
                    .uiFont(.caption2)
                    .toggleStyle(.checkbox)

                Button {
                    Task { await runAutofill() }
                } label: {
                    Label(
                        english ? "Autofill Veteran Draft" : "職人テンプレートで下書き自動入力",
                        systemImage: "sparkles"
                    )
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(isBusy || isLoading || selectedRepo.isEmpty)

                Button {
                    Task { await saveSingleDraft() }
                } label: {
                    Label(english ? "Save Draft" : "下書き保存", systemImage: "square.and.arrow.down")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(isBusy || isLoading || reportId.isEmpty)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color(nsColor: .controlBackgroundColor).opacity(0.6))

            Divider()

            HStack(spacing: 12) {
                Picker("", selection: $singleTab) {
                    Text(english ? "1. Cover & Summary" : "1. 表紙・総評").tag(SingleTab.metadata)
                    Text(english ? "2. Findings (\(findings.count))" : "2. 指摘（\(findings.count)）").tag(SingleTab.findings)
                    Text(english ? "3. Preflight & PDF" : "3. 出力・チェック").tag(SingleTab.preflight)
                    Text(english ? "4. Live Preview" : "4. プレビュー").tag(SingleTab.preview)
                }
                .pickerStyle(.segmented)
                .fixedSize()
                Spacer()
                let confirmedCnt = findings.filter { $0.reviewStatus == "confirmed" }.count
                let pendingCnt = findings.filter { $0.reviewStatus == "pending" }.count
                Text(
                    english
                        ? "Confirmed: \(confirmedCnt) · Pending: \(pendingCnt)"
                        : "確認済: \(confirmedCnt)件 · 未評価: \(pendingCnt)件"
                )
                .uiFont(.caption.monospacedDigit())
                .foregroundStyle(pendingCnt == 0 ? .green : .secondary)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)

            Divider()

            if isLoading {
                VStack(spacing: 10) {
                    ProgressView()
                    Text(english ? "Loading pinned audit draft…" : "監査下書きを読み込み中…")
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                switch singleTab {
                case .metadata:
                    singleMetadataTab
                case .findings:
                    singleFindingsTab
                case .preflight:
                    singlePreflightTab
                case .preview:
                    previewCanvasSection(refreshAction: { Task { await loadSinglePreview() } })
                        .padding(12)
                }
            }
        }
    }

    private var singleMetadataTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    labeledField(english ? "Client Name *" : "顧客名 *", text: $clientName)
                    labeledField(english ? "Recipient *" : "提出先 *", text: $recipient)
                }
                HStack(spacing: 12) {
                    labeledField(english ? "Document ID *" : "文書ID *", text: $documentId)
                    labeledField(english ? "Version *" : "版 *", text: $version)
                    labeledField(english ? "Review Period *" : "確認期間 *", text: $reviewPeriod)
                }
                HStack(spacing: 12) {
                    labeledField(english ? "Handling Classification *" : "取扱区分 *", text: $handlingClassification)
                    labeledField(english ? "Author *" : "作成者 *", text: $author)
                    labeledField(english ? "Reviewer *" : "確認者 *", text: $reviewer)
                }
                labeledEditor(english ? "Executive Conclusion *" : "1. 総合所見・エグゼクティブ結論 *", text: $executiveConclusion, height: 90)
                labeledEditor(english ? "Audit Scope *" : "2. 対象範囲 *", text: $scopeText, height: 64)
                labeledEditor(english ? "Audit Methods *" : "3. 確認手法 *", text: $methodsText, height: 64)
                labeledEditor(english ? "Limitations & Out of Scope *" : "4. 制約・対象外および免責 *", text: $limitationsText, height: 70)
            }
            .padding(16)
        }
    }

    private var singleFindingsTab: some View {
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                HStack(spacing: 4) {
                    ForEach(["ALL", "P0", "P1", "P2", "P3"], id: \.self) { t in
                        Button(t == "ALL" ? (english ? "All" : "全て") : t) {
                            tierFilter = t
                        }
                        .buttonStyle(.bordered)
                        .tint(tierFilter == t ? .accentColor : .secondary)
                        .controlSize(.mini)
                    }
                    Spacer()
                }
                .padding(8)
                Divider()
                List(selection: $selectedFindingId) {
                    ForEach(filteredFindingIndices, id: \.self) { idx in
                        let item = findings[idx]
                        HStack(spacing: 6) {
                            Text(item.findingId)
                                .uiFont(.caption2.monospaced().weight(.bold))
                            Text(item.machinePriority)
                                .uiFont(.caption2.weight(.semibold))
                                .padding(.horizontal, 4)
                                .padding(.vertical, 1)
                                .background(tierColor(item.machinePriority).opacity(0.18), in: Capsule())
                                .foregroundStyle(tierColor(item.machinePriority))
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.title)
                                    .uiFont(.caption)
                                    .lineLimit(1)
                                Text(statusLabel(item.reviewStatus))
                                    .uiFont(.caption2)
                                    .foregroundStyle(item.reviewStatus == "confirmed" ? .green : (item.reviewStatus == "pending" ? .orange : .secondary))
                            }
                        }
                        .tag(item.findingId)
                    }
                }
            }
            .frame(width: 310)

            Divider()

            if let selId = selectedFindingId, let idx = findings.firstIndex(where: { $0.findingId == selId }) {
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("\(findings[idx].findingId) · \(findings[idx].title)")
                                .uiFont(.subheadline.weight(.semibold))
                            Spacer()
                        }
                        if !findings[idx].location.isEmpty {
                            Text(findings[idx].location)
                                .uiFont(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(english ? "Human Decision" : "人による判定")
                                    .uiFont(.caption2.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                Picker("", selection: $findings[idx].reviewStatus) {
                                    Text(english ? "Pending" : "未評価").tag("pending")
                                    Text(english ? "Confirmed" : "人が根拠を確認").tag("confirmed")
                                    Text(english ? "Needs Review" : "要確認").tag("needs_review")
                                    Text(english ? "Not Applicable" : "非該当").tag("not_applicable")
                                    Text(english ? "Out of Scope" : "対象外").tag("out_of_scope")
                                }
                                .labelsHidden()
                            }
                            VStack(alignment: .leading, spacing: 3) {
                                Text(english ? "Customer Severity" : "顧客向け重要度")
                                    .uiFont(.caption2.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                Picker("", selection: $findings[idx].customerSeverity) {
                                    Text(english ? "Unset" : "未設定").tag("unset")
                                    Text(english ? "Critical" : "重大").tag("critical")
                                    Text(english ? "High" : "高").tag("high")
                                    Text(english ? "Medium" : "中").tag("medium")
                                    Text(english ? "Low" : "低").tag("low")
                                    Text(english ? "Informational" : "情報").tag("informational")
                                }
                                .labelsHidden()
                            }
                            labeledField(english ? "Evidence ID" : "根拠ID", text: $findings[idx].evidenceId)
                        }
                        HStack(spacing: 12) {
                            labeledField(english ? "Owner" : "担当", text: $findings[idx].owner)
                            labeledField(english ? "Due Date (YYYY-MM-DD / TBD)" : "目標期限 (YYYY-MM-DD / 未定)", text: $findings[idx].dueDate)
                        }
                        labeledEditor(english ? "Potential Impact" : "想定される影響", text: $findings[idx].impact, height: 70)
                        labeledEditor(english ? "Recommended Remediation" : "推奨修正方針", text: $findings[idx].remediation, height: 70)
                        labeledEditor(english ? "Completion Criteria" : "完了条件（受け入れ基準）", text: $findings[idx].completionCriteria, height: 56)
                        labeledEditor(english ? "Decision Reason (for Needs Review / N/A / Out of Scope)" : "判定理由（要確認・非該当・対象外の場合）", text: $findings[idx].decisionReason, height: 56)
                    }
                    .padding(14)
                }
            } else {
                VStack(spacing: 8) {
                    Image(systemName: "doc.text.magnifyingglass")
                        .uiFont(.title2)
                        .foregroundStyle(.secondary)
                    Text(english ? "Select a finding from the left list to review." : "左の一覧から指摘事項を選択して編集してください。")
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private var singlePreflightTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                GroupBox(english ? "Pre-Delivery Checklist (Required for Final Delivery Copy)" : "提出前チェックリスト（正式提出版の出力に必須）") {
                    VStack(alignment: .leading, spacing: 8) {
                        Toggle(english ? "Confirmed target repository and full 40-char commit SHA" : "対象リポジトリと完全コミットSHAを確認した", isOn: $preScopeConfirmed)
                        Toggle(english ? "Verified summary counts match detailed findings and exclusions" : "集計サマリーと明細・除外内訳の一致を確認した", isOn: $preCountsChecked)
                        Toggle(english ? "Confirmed no raw secrets, credentials, or internal URLs are included" : "秘密情報の生値や内部URLが含まれないことを確認した", isOn: $preNoSensitiveData)
                        Toggle(english ? "Confirmed authorized recipient and secure delivery route" : "提出先と安全な送付経路を確認した", isOn: $preDeliveryRouteConfirmed)
                    }
                    .uiFont(.caption)
                    .padding(10)
                }

                GroupBox(english ? "Delivery Readiness Check" : "提出版ゲート判定") {
                    VStack(alignment: .leading, spacing: 6) {
                        if readinessReady {
                            Label(english ? "Ready for Final Delivery PDF export." : "すべての必須項目・チェックが完了しています。正式提出版PDFを出力できます。", systemImage: "checkmark.seal.fill")
                                .foregroundStyle(.green)
                                .uiFont(.caption.weight(.semibold))
                        } else if readinessErrors.isEmpty {
                            Text(english ? "Click \"Save Draft\" to evaluate delivery readiness." : "「下書き保存」を実行すると提出版チェック結果が更新されます。")
                                .uiFont(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            Label(
                                english ? "\(readinessErrors.count) item(s) remaining before Final Delivery:" : "正式提出版の出力前に \(readinessErrors.count) 件の未完了項目があります：",
                                systemImage: "exclamationmark.triangle.fill"
                            )
                            .foregroundStyle(.orange)
                            .uiFont(.caption.weight(.semibold))
                            ForEach(readinessErrors.prefix(12), id: \.self) { err in
                                Text("• \(err)")
                                    .uiFont(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            if readinessErrors.count > 12 {
                                Text(english ? "... and \(readinessErrors.count - 12) more." : "… ほか \(readinessErrors.count - 12) 件")
                                    .uiFont(.caption2)
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                HStack(spacing: 12) {
                    Spacer()
                    Button {
                        Task { await saveAndExportSinglePdf(final: false) }
                    } label: {
                        Label(english ? "Export Draft PDF" : "確認用ドラフトPDFを出力", systemImage: "doc.text")
                    }
                    .buttonStyle(.bordered)
                    .disabled(isBusy || reportId.isEmpty)

                    Button {
                        Task { await saveAndExportSinglePdf(final: true) }
                    } label: {
                        if isBusy {
                            ProgressView().controlSize(.small)
                        } else {
                            Label(english ? "Export Final Delivery PDF" : "正式提出版（FINAL）PDFを出力", systemImage: "checkmark.seal")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isBusy || reportId.isEmpty)
                }
            }
            .padding(16)
        }
    }

    private func previewCanvasSection(refreshAction: @escaping () -> Void) -> some View {
        VStack(spacing: 8) {
            HStack(spacing: 10) {
                Button {
                    if previewPageIndex > 0 { previewPageIndex -= 1 }
                } label: {
                    Image(systemName: "chevron.left")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(previewPageIndex <= 0 || previewPages.isEmpty)

                Text(
                    previewPages.isEmpty
                        ? (english ? "No pages" : "ページなし")
                        : "\(previewPageIndex + 1) / \(previewPages.count)"
                )
                .uiFont(.caption.monospacedDigit().weight(.semibold))

                Button {
                    if previewPageIndex + 1 < previewPages.count { previewPageIndex += 1 }
                } label: {
                    Image(systemName: "chevron.right")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(previewPageIndex + 1 >= previewPages.count)

                Text(english ? "Switch the font dropdown above to compare typography live." : "右上の書体プルダウンを切り替えるとリアルタイムにプレビューが変わります。")
                    .uiFont(.caption2)
                    .foregroundStyle(.secondary)

                Spacer()

                Button {
                    refreshAction()
                } label: {
                    Label(english ? "Refresh" : "再描画", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(previewLoading)
            }

            if previewLoading {
                VStack(spacing: 8) {
                    ProgressView()
                    Text(english ? "Rendering preview…" : "プレビューを生成中…")
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color(nsColor: .controlBackgroundColor).opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
            } else if previewPages.indices.contains(previewPageIndex) {
                LiveHtmlPreviewView(html: previewPages[previewPageIndex])
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator))
            } else {
                VStack(spacing: 8) {
                    Image(systemName: "doc.text.viewfinder")
                        .uiFont(.title2)
                        .foregroundStyle(.secondary)
                    Text(english ? "Click Refresh to render a live preview." : "「再描画」を押すとプレビューが表示されます。")
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color(nsColor: .controlBackgroundColor).opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
            }
        }
    }

    private func loadSinglePreview() async {
        guard !reportId.isEmpty else { return }
        await MainActor.run { previewLoading = true }
        defer { Task { @MainActor in previewLoading = false } }
        guard await saveSingleDraft() else { return }
        do {
            let (status, json) = try await apiRequest("/api/report/client-pdf-html", body: [
                "report_id": reportId,
                "lang": reportLang,
                "final": false,
                "font_preset": fontPreset,
            ])
            if status == 200, let pages = json["pages"] as? [String] {
                await MainActor.run {
                    previewPages = pages
                    if previewPageIndex >= pages.count { previewPageIndex = 0 }
                }
            } else {
                await MainActor.run {
                    isErrorBanner = true
                    statusBanner = (json["error"] as? String) ?? "Preview failed (HTTP \(status))"
                }
            }
        } catch {
            await MainActor.run { isErrorBanner = true; statusBanner = error.localizedDescription }
        }
    }

    private func loadPortfolioPreview() async {
        await MainActor.run { previewLoading = true }
        defer { Task { @MainActor in previewLoading = false } }
        do {
            let (status, json) = try await apiRequest("/api/report/portfolio-pdf-html", body: [
                "client_name": clientName,
                "recipient": recipient,
                "handling_classification": handlingClassification,
                "document_id": documentId,
                "author": author,
                "reviewer": reviewer,
                "executive_conclusion": executiveConclusion,
                "final": portfolioFinal,
                "font_preset": fontPreset,
                "lang": reportLang,
            ])
            if status == 200, let pages = json["pages"] as? [String] {
                await MainActor.run {
                    previewPages = pages
                    if previewPageIndex >= pages.count { previewPageIndex = 0 }
                }
            } else {
                await MainActor.run {
                    isErrorBanner = true
                    statusBanner = (json["error"] as? String) ?? "Preview failed (HTTP \(status))"
                }
            }
        } catch {
            await MainActor.run { isErrorBanner = true; statusBanner = error.localizedDescription }
        }
    }

    // MARK: - Helpers

    private var filteredFindingIndices: [Int] {
        findings.indices.filter { tierFilter == "ALL" || findings[$0].machinePriority == tierFilter }
    }

    private func tierColor(_ tier: String) -> Color {
        switch tier {
        case "P0": return Color(red: 0.92, green: 0.24, blue: 0.28)
        case "P1": return .orange
        case "P2": return .yellow
        default: return .blue
        }
    }

    private func statusLabel(_ status: String) -> String {
        switch status {
        case "confirmed": return english ? "Confirmed" : "人が根拠を確認"
        case "needs_review": return english ? "Needs Review" : "要確認"
        case "not_applicable": return english ? "Not Applicable" : "非該当"
        case "out_of_scope": return english ? "Out of Scope" : "対象外"
        default: return english ? "Pending" : "未評価"
        }
    }

    private func labeledField(_ title: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .uiFont(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
            TextField("", text: text)
                .textFieldStyle(.roundedBorder)
        }
    }

    private func labeledEditor(_ title: String, text: Binding<String>, height: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .uiFont(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
            TextEditor(text: text)
                .uiFont(.caption)
                .frame(height: height)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(.separator))
        }
    }

    private func applyDraft(_ d: [String: Any], readiness: [String: Any]? = nil) {
        reportId = (d["id"] as? String) ?? ""
        repoId = (d["repo_id"] as? String) ?? ""
        auditSha = (d["audit_sha"] as? String) ?? ""
        branchRef = (d["branch_ref"] as? String) ?? ""
        clientName = (d["client_name"] as? String) ?? ""
        documentId = (d["document_id"] as? String) ?? ""
        version = (d["version"] as? String) ?? "1.0"
        recipient = (d["recipient"] as? String) ?? ""
        handlingClassification = (d["handling_classification"] as? String) ?? ""
        reviewPeriod = (d["review_period"] as? String) ?? ""
        author = (d["author"] as? String) ?? ""
        reviewer = (d["reviewer"] as? String) ?? ""
        executiveConclusion = (d["executive_conclusion"] as? String) ?? ""
        scopeText = (d["scope"] as? String) ?? ""
        methodsText = (d["methods"] as? String) ?? ""
        limitationsText = (d["limitations"] as? String) ?? ""

        let pf = (d["preflight"] as? [String: Any]) ?? [:]
        preScopeConfirmed = (pf["scope_confirmed"] as? Bool) ?? false
        preCountsChecked = (pf["counts_checked"] as? Bool) ?? false
        preNoSensitiveData = (pf["no_sensitive_data"] as? Bool) ?? false
        preDeliveryRouteConfirmed = (pf["delivery_route_confirmed"] as? Bool) ?? false

        let rawFindings = (d["findings"] as? [[String: Any]]) ?? []
        findings = rawFindings.compactMap { ClientReportFindingDraft(dict: $0) }
        if selectedFindingId == nil || !findings.contains(where: { $0.findingId == selectedFindingId }) {
            selectedFindingId = findings.first?.findingId
        }
        if let r = readiness {
            readinessReady = (r["ready"] as? Bool) ?? false
            readinessErrors = (r["errors"] as? [String]) ?? []
        }
    }

    private func buildDraftPayload() -> [String: Any] {
        [
            "id": reportId,
            "repo_id": repoId,
            "repo": selectedRepo,
            "audit_sha": auditSha,
            "client_name": clientName,
            "document_id": documentId,
            "version": version,
            "recipient": recipient,
            "handling_classification": handlingClassification,
            "review_period": reviewPeriod,
            "author": author,
            "reviewer": reviewer,
            "executive_conclusion": executiveConclusion,
            "scope": scopeText,
            "methods": methodsText,
            "limitations": limitationsText,
            "preflight": [
                "scope_confirmed": preScopeConfirmed,
                "counts_checked": preCountsChecked,
                "no_sensitive_data": preNoSensitiveData,
                "delivery_route_confirmed": preDeliveryRouteConfirmed,
            ],
            "findings": findings.map { $0.toPayload() },
        ]
    }

    // MARK: - Networking & PDF Rendering

    private func apiRequest(_ path: String, body: [String: Any]? = nil) async throws -> (Int, [String: Any]) {
        guard let url = URL(string: "http://127.0.0.1:\(port)\(path)") else {
            throw URLError(.badURL)
        }
        var req = URLRequest(url: url)
        req.timeoutInterval = 120
        req.setValue("http://127.0.0.1:\(port)", forHTTPHeaderField: "Origin")
        if let body {
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, resp) = try await URLSession.shared.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        return (status, obj)
    }

    private func loadSingleDraft(repo: String) async {
        await MainActor.run { isLoading = true; statusBanner = nil }
        defer { Task { @MainActor in isLoading = false } }
        do {
            let encoded = repo.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? repo
            let (status, json) = try await apiRequest("/api/report/client-draft?repo=\(encoded)")
            if status != 200 || (json["ok"] as? Bool) != true {
                await MainActor.run {
                    isErrorBanner = true
                    statusBanner = (json["error"] as? String) ?? "HTTP \(status)"
                }
                return
            }
            if let draft = json["draft"] as? [String: Any] {
                await MainActor.run { applyDraft(draft) }
            }
        } catch {
            await MainActor.run { isErrorBanner = true; statusBanner = error.localizedDescription }
        }
    }

    private func runAutofill() async {
        await MainActor.run { isBusy = true; statusBanner = nil }
        defer { Task { @MainActor in isBusy = false } }
        do {
            var payload: [String: Any] = [
                "repo": selectedRepo,
                "lang": reportLang,
                "apply_recommended_status": applyRecommendedStatuses,
            ]
            if !reportId.isEmpty {
                payload["draft"] = buildDraftPayload()
            }
            let (status, json) = try await apiRequest("/api/report/client-draft/autofill", body: payload)
            if status != 200 || (json["ok"] as? Bool) != true {
                await MainActor.run {
                    isErrorBanner = true
                    statusBanner = (json["error"] as? String) ?? "Autofill failed (HTTP \(status))"
                }
                return
            }
            if let draft = json["draft"] as? [String: Any] {
                let readiness = json["readiness"] as? [String: Any]
                await MainActor.run {
                    applyDraft(draft, readiness: readiness)
                    isErrorBanner = false
                    statusBanner = english
                        ? "✓ Autofilled veteran-auditor draft. Please review and adjust before final export."
                        : "✓ 職人テンプレートで下書きを一括入力しました。内容を確認・調整して出力してください。"
                }
            }
        } catch {
            await MainActor.run { isErrorBanner = true; statusBanner = error.localizedDescription }
        }
    }

    @discardableResult
    private func saveSingleDraft() async -> Bool {
        await MainActor.run { isBusy = true; statusBanner = nil }
        defer { Task { @MainActor in isBusy = false } }
        do {
            let (status, json) = try await apiRequest("/api/report/client-draft", body: buildDraftPayload())
            if status != 200 || (json["ok"] as? Bool) != true {
                await MainActor.run {
                    isErrorBanner = true
                    statusBanner = (json["error"] as? String) ?? "Save failed (HTTP \(status))"
                }
                return false
            }
            if let draft = json["draft"] as? [String: Any] {
                let readiness = json["readiness"] as? [String: Any]
                await MainActor.run {
                    applyDraft(draft, readiness: readiness)
                    isErrorBanner = false
                    statusBanner = english ? "✓ Saved report draft." : "✓ レポート下書きを保存しました。"
                }
            }
            return true
        } catch {
            await MainActor.run { isErrorBanner = true; statusBanner = error.localizedDescription }
            return false
        }
    }

    private func saveAndExportSinglePdf(final: Bool) async {
        guard await saveSingleDraft() else { return }
        await MainActor.run { isBusy = true; statusBanner = nil }
        defer { Task { @MainActor in isBusy = false } }
        do {
            let (status, json) = try await apiRequest("/api/report/client-pdf-html", body: [
                "report_id": reportId,
                "lang": reportLang,
                "final": final,
                "font_preset": fontPreset,
            ])
            if let r = json["readiness"] as? [String: Any] {
                await MainActor.run {
                    readinessReady = (r["ready"] as? Bool) ?? false
                    readinessErrors = (r["errors"] as? [String]) ?? []
                }
            }
            if status != 200 || (json["ok"] as? Bool) != true {
                await MainActor.run {
                    isErrorBanner = true
                    statusBanner = (json["error"] as? String) ?? "Export failed (HTTP \(status))"
                }
                return
            }
            guard let pages = json["pages"] as? [String], !pages.isEmpty else { return }
            let safeSlug = selectedRepo.replacingOccurrences(of: "/", with: "-")
            let suffix = final ? "Security-Audit-Report-FINAL" : "Security-Audit-Report-DRAFT"
            try await renderAndSavePages(pages, defaultFilename: "\(safeSlug)-\(suffix).pdf")
        } catch {
            await MainActor.run { isErrorBanner = true; statusBanner = error.localizedDescription }
        }
    }

    private func exportPortfolioPdf() async {
        await MainActor.run { isBusy = true; statusBanner = nil }
        defer { Task { @MainActor in isBusy = false } }
        do {
            let (status, json) = try await apiRequest("/api/report/portfolio-pdf-html", body: [
                "client_name": clientName,
                "recipient": recipient,
                "handling_classification": handlingClassification,
                "document_id": documentId,
                "author": author,
                "reviewer": reviewer,
                "executive_conclusion": executiveConclusion,
                "final": portfolioFinal,
                "font_preset": fontPreset,
                "lang": reportLang,
            ])
            if status != 200 || (json["ok"] as? Bool) != true {
                await MainActor.run {
                    isErrorBanner = true
                    statusBanner = (json["error"] as? String) ?? "Portfolio export failed (HTTP \(status))"
                }
                return
            }
            guard let pages = json["pages"] as? [String], !pages.isEmpty else { return }
            let suffix = portfolioFinal ? "Portfolio-Security-Audit-FINAL" : "Portfolio-Security-Audit-DRAFT"
            try await renderAndSavePages(pages, defaultFilename: "RepoAUDT-\(suffix).pdf")
        } catch {
            await MainActor.run { isErrorBanner = true; statusBanner = error.localizedDescription }
        }
    }

    private func renderAndSavePages(_ pages: [String], defaultFilename: String) async throws {
        let combined = PDFDocument()
        for html in pages {
            let data: Data = try await withCheckedThrowingContinuation { continuation in
                DispatchQueue.main.async {
                    StudioPdfRenderer().render(html: html) { continuation.resume(with: $0) }
                }
            }
            if let doc = PDFDocument(data: data) {
                for i in 0..<doc.pageCount {
                    if let page = doc.page(at: i) {
                        combined.insert(page, at: combined.pageCount)
                    }
                }
            }
        }
        guard combined.pageCount > 0, let pdfData = combined.dataRepresentation() else {
            throw CocoaError(.fileWriteUnknown)
        }
        let saveURL: URL? = await MainActor.run {
            let panel = NSSavePanel()
            panel.allowedContentTypes = [.pdf]
            panel.nameFieldStringValue = defaultFilename
            panel.canCreateDirectories = true
            return panel.runModal() == .OK ? panel.url : nil
        }
        guard let targetURL = saveURL else { return }
        try pdfData.write(to: targetURL, options: .atomic)
        NSWorkspace.shared.activateFileViewerSelecting([targetURL])
        await MainActor.run {
            isErrorBanner = false
            statusBanner = english
                ? "✓ Saved \(combined.pageCount)-page PDF report."
                : "✓ \(combined.pageCount)ページの顧客提出用PDF報告書を保存しました。"
        }
    }
}

private struct LiveHtmlPreviewView: NSViewRepresentable {
    let html: String

    func makeNSView(context: Context) -> WKWebView {
        let wv = WKWebView(frame: .zero, configuration: WKWebViewConfiguration())
        wv.setValue(false, forKey: "drawsBackground")
        return wv
    }

    func updateNSView(_ webView: WKWebView, context: Context) {
        webView.loadHTMLString(html, baseURL: nil)
    }
}

private final class StudioPdfRenderer: NSObject, WKNavigationDelegate {
    private var webView: WKWebView?
    private var completion: ((Result<Data, Error>) -> Void)?
    private var selfRetain: StudioPdfRenderer?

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
