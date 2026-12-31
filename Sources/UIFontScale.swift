import SwiftUI

// MARK: - App-Wide UI Font Scale

enum UIFontScale {
    static let storageKey = "uiFontScale"
    static let defaultScale: Double = 1.0
    static let minScale: Double = 0.85
    static let maxScale: Double = 1.40
    static let step: Double = 0.05

    struct Preset: Identifiable, Hashable {
        let id: String
        let scale: Double
        let shortJa: String
        let shortEn: String

        func label(english: Bool) -> String {
            let pct = UIFontScale.percentLabel(for: scale)
            return english ? "\(shortEn) (\(pct))" : "\(shortJa) (\(pct))"
        }

        func shortLabel(english: Bool) -> String {
            english ? shortEn : shortJa
        }
    }

    static let presets: [Preset] = [
        Preset(id: "small", scale: 0.85, shortJa: "小", shortEn: "Small"),
        Preset(id: "standard", scale: 1.00, shortJa: "標準", shortEn: "Standard"),
        Preset(id: "large", scale: 1.15, shortJa: "大", shortEn: "Large"),
        Preset(id: "xlarge", scale: 1.30, shortJa: "特大", shortEn: "XL"),
    ]

    static func clamp(_ value: Double) -> Double {
        let bounded = min(max(value, minScale), maxScale)
        return (bounded * 100.0).rounded() / 100.0
    }

    static func currentFromDefaults() -> Double {
        let stored = UserDefaults.standard.object(forKey: storageKey) as? Double ?? defaultScale
        return clamp(stored)
    }

    static func setInDefaults(_ value: Double) {
        UserDefaults.standard.set(clamp(value), forKey: storageKey)
    }

    static func zoomIn() {
        setInDefaults(currentFromDefaults() + step)
    }

    static func zoomOut() {
        setInDefaults(currentFromDefaults() - step)
    }

    static func reset() {
        setInDefaults(defaultScale)
    }

    static func percentLabel(for value: Double) -> String {
        "\(Int((clamp(value) * 100.0).rounded()))%"
    }

    static func isSelected(_ current: Double, preset: Double) -> Bool {
        abs(clamp(current) - preset) < 0.015
    }

    static func dynamicTypeSize(for value: Double) -> DynamicTypeSize {
        let s = clamp(value)
        switch s {
        case ..<0.90: return .xSmall
        case ..<0.96: return .small
        case ..<1.05: return .medium
        case ..<1.12: return .xLarge
        case ..<1.20: return .xxLarge
        case ..<1.27: return .accessibility1
        case ..<1.36: return .accessibility2
        default: return .accessibility3
        }
    }
}

// MARK: - Environment Value

private struct UIFontScaleEnvironmentKey: EnvironmentKey {
    static let defaultValue: Double = UIFontScale.defaultScale
}

extension EnvironmentValues {
    var uiFontScale: Double {
        get { self[UIFontScaleEnvironmentKey.self] }
        set { self[UIFontScaleEnvironmentKey.self] = UIFontScale.clamp(newValue) }
    }
}

// MARK: - Scaled Font System (macOS Native Crisp Vector Scaling)

struct ScaledFontStyle: Equatable {
    var baseSize: CGFloat
    var weight: Font.Weight?
    var design: Font.Design = .default
    var isMonospacedDigit: Bool = false

    static let largeTitle = ScaledFontStyle(baseSize: 26)
    static let title = ScaledFontStyle(baseSize: 22)
    static let title2 = ScaledFontStyle(baseSize: 17)
    static let title3 = ScaledFontStyle(baseSize: 15)
    static let headline = ScaledFontStyle(baseSize: 13, weight: .bold)
    static let body = ScaledFontStyle(baseSize: 13)
    static let callout = ScaledFontStyle(baseSize: 12)
    static let subheadline = ScaledFontStyle(baseSize: 11)
    static let footnote = ScaledFontStyle(baseSize: 10)
    static let caption = ScaledFontStyle(baseSize: 10)
    static let caption2 = ScaledFontStyle(baseSize: 9.5)

    static func from(_ style: Font.TextStyle) -> ScaledFontStyle {
        switch style {
        case .largeTitle: return .largeTitle
        case .title: return .title
        case .title2: return .title2
        case .title3: return .title3
        case .headline: return .headline
        case .body: return .body
        case .callout: return .callout
        case .subheadline: return .subheadline
        case .footnote: return .footnote
        case .caption: return .caption
        case .caption2: return .caption2
        @unknown default: return .body
        }
    }

    static func system(size: CGFloat, weight: Font.Weight? = nil, design: Font.Design = .default) -> ScaledFontStyle {
        ScaledFontStyle(baseSize: size, weight: weight, design: design)
    }

    static func system(_ style: Font.TextStyle, design: Font.Design = .default, weight: Font.Weight? = nil) -> ScaledFontStyle {
        let base = from(style)
        return ScaledFontStyle(baseSize: base.baseSize, weight: weight ?? base.weight, design: design)
    }

    func bold() -> ScaledFontStyle {
        var copy = self
        copy.weight = .bold
        return copy
    }

    func weight(_ w: Font.Weight) -> ScaledFontStyle {
        var copy = self
        copy.weight = w
        return copy
    }

    func monospaced() -> ScaledFontStyle {
        var copy = self
        copy.design = .monospaced
        return copy
    }

    func monospacedDigit() -> ScaledFontStyle {
        var copy = self
        copy.isMonospacedDigit = true
        return copy
    }

    func resolvedFont(scale: Double) -> Font {
        let clamped = UIFontScale.clamp(scale)
        let scaledSize = max(8.0, (baseSize * CGFloat(clamped) * 2.0).rounded() / 2.0)
        var font = Font.system(size: scaledSize, weight: weight ?? .regular, design: design)
        if isMonospacedDigit {
            font = font.monospacedDigit()
        }
        return font
    }
}

private struct ScaledFontModifier: ViewModifier {
    let style: ScaledFontStyle
    @Environment(\.uiFontScale) private var uiFontScale

    func body(content: Content) -> some View {
        content.font(style.resolvedFont(scale: uiFontScale))
    }
}

private struct AppFontScaleRootModifier: ViewModifier {
    let scale: Double

    func body(content: Content) -> some View {
        let clamped = UIFontScale.clamp(scale)
        content
            .environment(\.uiFontScale, clamped)
            .dynamicTypeSize(UIFontScale.dynamicTypeSize(for: clamped))
            .font(ScaledFontStyle.body.resolvedFont(scale: clamped))
    }
}

extension View {
    func uiFont(_ style: ScaledFontStyle) -> some View {
        modifier(ScaledFontModifier(style: style))
    }

    func applyAppFontScale(_ scale: Double) -> some View {
        modifier(AppFontScaleRootModifier(scale: scale))
    }
}

// MARK: - Settings Card ("外観・フォント設定" in Runtime & Update View)

struct FontScaleSettingsCard: View {
    @AppStorage(UIFontScale.storageKey) private var uiFontScale: Double = UIFontScale.defaultScale
    let english: Bool

    private var clampedScale: Double {
        UIFontScale.clamp(uiFontScale)
    }

    private var sliderBinding: Binding<Double> {
        Binding(
            get: { clampedScale },
            set: { uiFontScale = UIFontScale.clamp($0) }
        )
    }

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: "textformat.size")
                        .uiFont(.headline)
                        .foregroundStyle(SemanticColors.role("actionText"))
                    VStack(alignment: .leading, spacing: 3) {
                        Text(english ? "Appearance & Font Size" : "外観・フォント設定")
                            .uiFont(.headline)
                        Text(english
                             ? "Adjust text size uniformly across all screens (instant, no restart required)."
                             : "全画面の文字サイズを統一して調整できます（再起動不要・即時反映）。")
                            .uiFont(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(UIFontScale.percentLabel(for: clampedScale))
                        .uiFont(.callout.bold().monospacedDigit())
                        .foregroundStyle(SemanticColors.role("actionText"))
                        .padding(.horizontal, 9)
                        .padding(.vertical, 3)
                        .background(SemanticColors.role("actionText").opacity(0.12), in: Capsule())
                }

                Divider()

                // Preset buttons
                VStack(alignment: .leading, spacing: 8) {
                    Text(english ? "Font Size Presets" : "フォントサイズプリセット")
                        .uiFont(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

                    HStack(spacing: 8) {
                        ForEach(UIFontScale.presets) { preset in
                            let selected = UIFontScale.isSelected(clampedScale, preset: preset.scale)
                            Button {
                                uiFontScale = preset.scale
                            } label: {
                                Text(preset.label(english: english))
                                    .uiFont(.caption.weight(selected ? .semibold : .medium))
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                            }
                            .buttonStyle(.bordered)
                            .tint(selected ? SemanticColors.role("action") : nil)
                            .controlSize(.small)
                        }

                        Spacer(minLength: 4)

                        Button(english ? "Reset to Default" : "デフォルトに戻す") {
                            uiFontScale = UIFontScale.defaultScale
                        }
                        .buttonStyle(.borderless)
                        .uiFont(.caption)
                        .foregroundStyle(.secondary)
                        .disabled(UIFontScale.isSelected(clampedScale, preset: UIFontScale.defaultScale))
                    }
                }

                // Custom scale slider
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(english ? "Custom Scale" : "カスタム倍率")
                            .uiFont(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text("85% – 140%")
                            .uiFont(.caption2.monospacedDigit())
                            .foregroundStyle(.tertiary)
                    }
                    HStack(spacing: 12) {
                        Text("A")
                            .uiFont(.caption2)
                            .foregroundStyle(.secondary)
                        Slider(
                            value: sliderBinding,
                            in: UIFontScale.minScale...UIFontScale.maxScale,
                            step: UIFontScale.step
                        )
                        Text("A")
                            .uiFont(.title3.bold())
                            .foregroundStyle(.secondary)
                        Text(UIFontScale.percentLabel(for: clampedScale))
                            .uiFont(.callout.monospacedDigit().weight(.semibold))
                            .frame(minWidth: 46, alignment: .trailing)
                    }
                }

                // Live Preview Card
                VStack(alignment: .leading, spacing: 8) {
                    Text(english ? "Display Preview" : "表示プレビュー")
                        .uiFont(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

                    VStack(alignment: .leading, spacing: 8) {
                        Text(english ? "Screen Title Preview" : "画面タイトルのプレビュー")
                            .uiFont(.title2.bold())
                        Text(english ? "Section Heading" : "セクション見出し")
                            .uiFont(.headline)
                        Text(english
                             ? "Audit summaries, priority alerts, and repository statuses are scaled cleanly at \(UIFontScale.percentLabel(for: clampedScale))."
                             : "監査サマリーや優先度アラート、各リポジトリのステータスが \(UIFontScale.percentLabel(for: clampedScale)) で表示されます。")
                            .uiFont(.body)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        HStack(spacing: 8) {
                            Text(english ? "PASS · Criteria met" : "基準内 · PASS")
                                .uiFont(.caption.weight(.semibold))
                                .foregroundStyle(SemanticColors.role("successText"))
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(SemanticColors.role("successText").opacity(0.14), in: Capsule())
                            Text("src/lib/auth.ts:42 · P0:0 P1:0")
                                .uiFont(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .textBackgroundColor).opacity(0.65), in: RoundedRectangle(cornerRadius: 10))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10)
                            .stroke(Color.secondary.opacity(0.2), lineWidth: 1)
                    )
                }
            }
            .padding(6)
        }
    }
}

// MARK: - Compact Toolbar Popover ("Aa" Button)

struct FontScalePopoverView: View {
    @AppStorage(UIFontScale.storageKey) private var uiFontScale: Double = UIFontScale.defaultScale
    let english: Bool

    private var clampedScale: Double {
        UIFontScale.clamp(uiFontScale)
    }

    private var sliderBinding: Binding<Double> {
        Binding(
            get: { clampedScale },
            set: { uiFontScale = UIFontScale.clamp($0) }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(
                    english ? "Text Size" : "文字サイズ",
                    systemImage: "textformat.size"
                )
                .uiFont(.headline)
                Spacer()
                Text(UIFontScale.percentLabel(for: clampedScale))
                    .uiFont(.callout.bold().monospacedDigit())
                    .foregroundStyle(SemanticColors.role("actionText"))
            }

            HStack(spacing: 6) {
                ForEach(UIFontScale.presets) { preset in
                    let selected = UIFontScale.isSelected(clampedScale, preset: preset.scale)
                    Button {
                        uiFontScale = preset.scale
                    } label: {
                        Text(preset.shortLabel(english: english))
                            .uiFont(.caption.weight(selected ? .bold : .medium))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 4)
                    }
                    .buttonStyle(.bordered)
                    .tint(selected ? SemanticColors.role("action") : nil)
                    .controlSize(.small)
                }
            }

            HStack(spacing: 10) {
                Text("A")
                    .uiFont(.caption2)
                    .foregroundStyle(.secondary)
                Slider(
                    value: sliderBinding,
                    in: UIFontScale.minScale...UIFontScale.maxScale,
                    step: UIFontScale.step
                )
                Text("A")
                    .uiFont(.headline.bold())
                    .foregroundStyle(.secondary)
            }

            HStack {
                Text(english ? "Shortcuts: ⌘+ / ⌘- / ⌘0" : "ショートカット: ⌘+ / ⌘- / ⌘0")
                    .uiFont(.caption2)
                    .foregroundStyle(.tertiary)
                Spacer()
                Button(english ? "Reset" : "標準に戻す") {
                    uiFontScale = UIFontScale.defaultScale
                }
                .buttonStyle(.borderless)
                .uiFont(.caption)
                .disabled(UIFontScale.isSelected(clampedScale, preset: UIFontScale.defaultScale))
            }
        }
        .padding(14)
        .frame(width: 280)
        .applyAppFontScale(clampedScale)
    }
}
