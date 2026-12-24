import CoreText
import SwiftUI

/// The look hallpass shares with Fleet's Mac app: warm neutrals, Archivo, and
/// color only where it says something.
enum Theme {
    static let ground = Color(light: 0xFFFFFF, dark: 0x1E1F1B)
    static let side = Color(light: 0xF6F6F4, dark: 0x262722)
    static let field = Color(light: 0xF3F2EE, dark: 0x282923)
    static let text = Color(light: 0x181915, dark: 0xF6F5EF)
    static let muted = Color(light: 0x5A5B53, dark: 0xB3B2A8)
    static let rule = Color(light: 0xE7E6E1, dark: 0x33342E)
    /// The one thing to do next. The text's own color at night.
    static let accent = Color(light: 0x1B5CE0, dark: 0xF6F5EF)
    static let allowed = Color(light: 0x14785A, dark: 0x5FD3A6)
    /// Lets agents do more, which is worth a second look.
    static let care = Color(light: 0x845200, dark: 0xF0B45A)
    static let failed = Color(light: 0xBF3018, dark: 0xFF8A75)

    /// A repository keeps one color. None of them is one that says something.
    static func ink(_ name: String) -> Color { inks[Int(Glyph.hash(name) >> 16) % inks.count] }

    private static let inks = [
        Color(light: 0x1F7DB8, dark: 0x86BEEA), Color(light: 0x00858A, dark: 0x5CCBD8), Color(light: 0xC0319A, dark: 0xEE8FD0),
        Color(light: 0x6B7D0E, dark: 0xC3CC62), Color(light: 0x6A5CC2, dark: 0x9FB0F7), Color(light: 0x9A3BC2, dark: 0xD69BEF),
    ]
}

/// The measures every page shares, so what's in one lines up with the next.
enum Measure {
    static let edge = 40.0, sidebar = 248.0, mark = 30.0
    static let work = 720.0, gutter = 72.0, rail = 260.0
    /// The narrowest page with room for a rail beside the work.
    static let wide = 800.0
}

extension Color {
    init(light: UInt32, dark: UInt32) {
        self.init(nsColor: NSColor(name: nil) { appearance in
            let hex = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255, alpha: 1)
        })
    }
}

/// Archivo from the app's resources, or the system font without them.
@MainActor enum Archivo {
    private static let base: CTFontDescriptor? = {
        guard let url = Bundle.main.url(forResource: "archivo", withExtension: "woff2") else { return nil }
        return (CTFontManagerCreateFontDescriptorsFromURL(url as CFURL) as? [CTFontDescriptor])?.first
    }()
    private struct Key: Hashable { var size, weight, width: Double }
    private static var made: [Key: Font] = [:]

    static func font(_ size: Double, weight: Double, width: Double) -> Font {
        let key = Key(size: size, weight: weight, width: width)
        if let font = made[key] { return font }
        guard let base else { return .system(size: size, weight: weight >= 600 ? .semibold : weight >= 500 ? .medium : .regular) }
        let axes: [UInt32: Double] = [0x7767_6874: weight, 0x7764_7468: width] // wght, wdth
        let described = CTFontDescriptorCreateCopyWithAttributes(base, [kCTFontVariationAttribute: axes] as CFDictionary)
        let font = Font(CTFontCreateWithFontDescriptor(described, size, nil))
        made[key] = font
        return font
    }
}

extension Font {
    /// For a page's title. Archivo is too heavy to read a page of.
    @MainActor static func title(_ size: Double, _ weight: Double = 600) -> Font { Archivo.font(size, weight: weight, width: 100) }

    /// For everything else.
    static func ui(_ size: Double = 13, _ weight: Weight = .regular) -> Font { .system(size: size, weight: weight) }

    /// For names the hallpass command takes: operations, routes, and paths.
    static func code(_ size: Double = 12) -> Font { .system(size: size, design: .monospaced) }
}

/// A name as mirrored pixels, as Fleet marks its agents.
struct Glyph: View {
    var name: String
    var size: Double

    init(_ name: String, size: Double) {
        self.name = name.lowercased()
        self.size = size
    }

    var body: some View {
        Pixels(hash: Self.hash(name)).fill(Theme.ink(name), style: FillStyle(antialiased: false))
            .frame(width: size, height: size).accessibilityHidden(true)
    }

    nonisolated static func hash(_ name: String) -> UInt32 { name.unicodeScalars.reduce(2_166_136_261) { ($0 ^ $1.value) &* 16_777_619 } }
}

private struct Pixels: Shape {
    var hash: UInt32

    func path(in r: CGRect) -> Path {
        let unit = r.width / 7
        return Path { p in
            for y in 0..<7 {
                for x in 0..<7 where hash >> UInt32(y * 4 + min(x, 6 - x)) & 1 == 1 {
                    p.addRect(CGRect(x: Double(x) * unit, y: Double(y) * unit, width: unit, height: unit))
                }
            }
        }
    }
}
