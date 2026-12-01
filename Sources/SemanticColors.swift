import AppKit
import SwiftUI

/// A shared role palette for SwiftUI and the embedded audit surface.
enum SemanticColors {
    private static let palettes: [String: [String: String]] = {
        guard let root = Bundle.main.resourceURL,
              let data = try? Data(contentsOf: root.appendingPathComponent("webui/semantic-colors.json")),
              let values = try? JSONSerialization.jsonObject(with: data) as? [String: [String: String]] else {
            return [:]
        }
        return values
    }()

    static func role(_ name: String) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let theme = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? "dark" : "light"
            guard let hex = palettes[theme]?[name],
                  let rgb = UInt32(hex.dropFirst(), radix: 16) else { return .labelColor }
            return NSColor(srgbRed: CGFloat((rgb >> 16) & 255) / 255,
                           green: CGFloat((rgb >> 8) & 255) / 255,
                           blue: CGFloat(rgb & 255) / 255, alpha: 1)
        })
    }

    static func severityRole(_ severity: String) -> String {
        switch severity.lowercased() {
        case "critical", "high": return "danger"
        case "medium", "warning": return "warning"
        case "low", "info", "suggestion": return "info"
        default: return "neutral"
        }
    }

    static func severityColor(_ severity: String) -> Color {
        let meaning = severityRole(severity)
        return meaning == "neutral" ? role("muted") : role(meaning + "Text")
    }

    /// Canonical P0–P3 text/badge colors (GitHub Primer / Snyk / Linear dark-mode split-token palette).
    static func tierColor(_ tier: String) -> Color {
        switch tier.uppercased() {
        case "P0": return Color(red: 0.984, green: 0.443, blue: 0.522) // #FB7185 Crimson Rose
        case "P1": return Color(red: 0.984, green: 0.573, blue: 0.235) // #FB923C Warm Orange
        case "P2": return Color(red: 0.918, green: 0.702, blue: 0.031) // #EAB308 Soft Gold
        case "P3": return Color(red: 0.580, green: 0.639, blue: 0.722) // #94A3B8 Cool Slate
        default: return role("muted")
        }
    }

    /// Canonical P0–P3 accent colors for vertical bars, solid badges, and charts.
    static func tierAccent(_ tier: String) -> Color {
        switch tier.uppercased() {
        case "P0": return Color(red: 0.957, green: 0.247, blue: 0.369) // #F43F5E
        case "P1": return Color(red: 0.976, green: 0.451, blue: 0.086) // #F97316
        case "P2": return Color(red: 0.792, green: 0.541, blue: 0.016) // #CA8A04
        case "P3": return Color(red: 0.392, green: 0.455, blue: 0.545) // #64748B
        default: return role("muted")
        }
    }

    static func severitySymbol(_ severity: String) -> String {
        switch severityRole(severity) {
        case "danger": return "exclamationmark.octagon"
        case "warning": return "exclamationmark.triangle"
        case "info": return "info.circle"
        default: return "minus.circle"
        }
    }
}
