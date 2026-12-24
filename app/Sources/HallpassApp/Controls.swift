import SwiftUI

/// A button without the system's chrome.
struct FlatButton: ButtonStyle {
    enum Look { case solid, tinted, plain }
    var look = Look.tinted
    var ink = Theme.text
    @Environment(\.isEnabled) private var enabled
    @State private var pointed = false

    func makeBody(configuration: Configuration) -> some View {
        let isPlain = look == .plain
        configuration.label
            .font(.ui(13, isPlain ? 540 : 600))
            .foregroundStyle(look == .solid ? Theme.ground : ink)
            .padding(.horizontal, isPlain ? 0 : 13).frame(height: isPlain ? 20 : 30)
            .background(fill(configuration.isPressed), in: .rect(cornerRadius: 7))
            .underline(isPlain && pointed && enabled)
            .opacity(!enabled ? 0.45 : configuration.isPressed ? 0.75 : 1)
            .contentShape(.rect).onHover { pointed = $0 }
    }

    private func fill(_ pressed: Bool) -> Color {
        switch look {
        case .solid: Theme.accent.opacity(pointed && enabled ? 0.9 : 1)
        case .tinted: Theme.text.opacity(pressed ? 0.16 : pointed && enabled ? 0.11 : 0.07)
        case .plain: .clear
        }
    }
}

/// A choice that reads as plain text until you point at it.
struct QuietMenu<Value: Hashable>: View {
    var label: String
    var all: [Value]
    @Binding var value: Value
    var ink = Theme.text
    var name: (Value) -> String
    @State private var pointed = false

    var body: some View {
        Menu {
            ForEach(all, id: \.self) { option in
                Toggle(name(option), isOn: Binding { option == value } set: { _ in value = option })
            }
        } label: {
            HStack(spacing: 6) {
                Text(name(value)).font(.ui(13, 540)).foregroundStyle(ink)
                Image(systemName: "chevron.down").font(.system(size: 8, weight: .bold)).foregroundStyle(Theme.muted)
            }
            .padding(.horizontal, 8).frame(height: 24)
            .background(pointed ? Theme.text.opacity(0.07) : .clear, in: .rect(cornerRadius: 5))
            .contentShape(.rect).onHover { pointed = $0 }
        }
        .menuStyle(.button).buttonStyle(.plain).menuIndicator(.hidden).fixedSize()
        // The words line up with what's around them, not the box.
        .padding(.trailing, -8)
        .accessibilityLabel(label).accessibilityValue(name(value))
    }
}

/// A checkbox whose whole row can be clicked.
struct Check<Words: View>: View {
    @Binding var isOn: Bool
    @ViewBuilder var words: Words

    var body: some View {
        Toggle(isOn: $isOn) { words }.toggleStyle(CheckStyle())
    }
}

private struct CheckStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        Button { configuration.isOn.toggle() } label: {
            HStack(alignment: .firstTextBaseline, spacing: 9) {
                Image(systemName: configuration.isOn ? "checkmark.square.fill" : "square")
                    .font(.system(size: 13)).foregroundStyle(configuration.isOn ? Theme.text : Theme.muted)
                VStack(alignment: .leading, spacing: 2) { configuration.label }
                Spacer(minLength: 0)
            }
            .padding(.vertical, 4).contentShape(.rect)
        }
        .buttonStyle(.plain).accessibilityAddTraits(configuration.isOn ? .isSelected : [])
    }
}

extension View {
    /// A field draws its own placeholder too faintly to read.
    func placeholder(_ text: String, isShown: Bool, font: Font) -> some View {
        overlay(alignment: .leading) {
            if isShown { Text(verbatim: text).font(font).foregroundStyle(Theme.muted).lineLimit(1).allowsHitTesting(false).accessibilityHidden(true) }
        }
    }
}

/// One line of text in a box, which darkens its edge while it has the keyboard.
struct Field: View {
    var label: String
    var prompt: String
    @Binding var text: String
    var isCode = false
    var submit: () -> Void
    @FocusState private var focused: Bool

    var body: some View {
        TextField(label, text: $text, prompt: Text(verbatim: ""))
            .labelsHidden().textFieldStyle(.plain).font(isCode ? .code(12.5) : .ui(14)).focused($focused).onSubmit(submit)
            .placeholder(prompt, isShown: text.isEmpty, font: isCode ? .code(12.5) : .ui(14))
            .padding(.horizontal, 10).frame(height: 30).background(Theme.field, in: .rect(cornerRadius: 6))
            .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(focused ? Theme.text : .clear, lineWidth: 1.4) }
    }
}
