import SwiftUI

/// Icons and colors for dashboard tiles. The server names icons after
/// lucide (web and desktop); here each maps to the closest SF Symbol
/// available on iOS 17.
enum DashboardStyle {
    private static let symbols: [String: String] = [
        "globe": "globe",
        "link": "link",
        "mail": "envelope",
        "calendar": "calendar",
        "file-text": "doc.text",
        "folder": "folder",
        "database": "cylinder.split.1x2",
        "server": "server.rack",
        "monitor": "display",
        "terminal": "terminal",
        "shield": "shield",
        "lock": "lock",
        "key": "key",
        "users": "person.2",
        "user": "person",
        "bar-chart": "chart.bar",
        "book": "book",
        "help-circle": "questionmark.circle",
        "settings": "gearshape",
        "cloud": "cloud",
        "phone": "phone",
        "message-square": "message",
        "video": "video",
        "printer": "printer",
        "wifi": "wifi",
        "home": "house",
        "building": "building.2",
        "briefcase": "briefcase",
        "clipboard": "clipboard",
        "credit-card": "creditcard",
        "shopping-cart": "cart",
        "wrench": "wrench.and.screwdriver",
        "code": "chevron.left.forwardslash.chevron.right",
        "git-branch": "arrow.triangle.branch",
        "hard-drive": "internaldrive",
        "camera": "camera",
        "map": "map",
        "bell": "bell",
        "star": "star",
        "headphones": "headphones",
    ]

    /// The tile's symbol: its icon, else the default for its kind (also for
    /// names this version doesn't know yet).
    static func symbol(for item: DashboardItem) -> String {
        if let symbol = symbols[item.icon] { return symbol }
        return item.kind == .launch ? "display" : "link"
    }

    /// Tile color, in shades that read on both light and dark backgrounds.
    /// Empty or unknown: the app's accent.
    static func color(_ name: String) -> Color {
        switch name {
        case "blue":   return Brand.dynamic(light: 0x2563EB, dark: 0x60A5FA)
        case "green":  return Brand.dynamic(light: 0x15803D, dark: 0x4ADE80)
        case "amber":  return Brand.dynamic(light: 0xB45309, dark: 0xFBBF24)
        case "red":    return Brand.dynamic(light: 0xB91C1C, dark: 0xF87171)
        case "violet": return Brand.dynamic(light: 0x6D28D9, dark: 0xA78BFA)
        case "slate":  return Brand.dynamic(light: 0x475569, dark: 0x94A3B8)
        case "teal":   return Brand.dynamic(light: 0x0F766E, dark: 0x2DD4BF)
        case "pink":   return Brand.dynamic(light: 0xBE185D, dark: 0xF472B6)
        default:       return Brand.primary
        }
    }
}
