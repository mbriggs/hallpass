import SwiftUI

/// A page: what it's about, what matters most on the left, and what surrounds
/// it on the right, or below the lead where there's no room.
struct Page<Mark: View, Under: View, Actions: View, Lead: View, Rest: View, Rail: View>: View {
    var title: String
    @ViewBuilder var mark: Mark
    @ViewBuilder var under: Under
    @ViewBuilder var actions: Actions
    @ViewBuilder var lead: Lead
    @ViewBuilder var rest: Rest
    @ViewBuilder var rail: Rail
    @State private var isWide = true

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 44) {
                HStack(alignment: .top, spacing: 14) {
                    mark.frame(width: Measure.mark, height: Measure.mark, alignment: .leading).padding(.top, 2)
                    VStack(alignment: .leading, spacing: 5) {
                        Text(title).font(.title(22)).textSelection(.enabled).accessibilityAddTraits(.isHeader)
                        under.font(.ui()).foregroundStyle(Theme.muted)
                    }
                    Spacer(minLength: 12)
                    HStack(spacing: 8) { actions }.buttonStyle(FlatButton()).fixedSize().padding(.top, 4)
                }
                if isWide {
                    HStack(alignment: .top, spacing: Measure.gutter) {
                        VStack(alignment: .leading, spacing: 48) { lead; rest }.frame(maxWidth: Measure.work, alignment: .leading)
                        VStack(alignment: .leading, spacing: 40) { rail }.frame(width: Measure.rail, alignment: .leading)
                    }
                } else {
                    VStack(alignment: .leading, spacing: 48) { lead; rail; rest }
                }
            }
            .padding(.horizontal, Measure.edge).padding(.top, 36).padding(.bottom, 56)
            .frame(maxWidth: Measure.work + Measure.gutter + Measure.rail + Measure.edge * 2, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .scrollBounceBehavior(.basedOnSize)
        .font(.ui()).foregroundStyle(Theme.text)
        .onGeometryChange(for: Bool.self) { $0.size.width >= Measure.wide } action: { isWide = $0 }
    }
}

/// A heading and what's under it.
struct Part<Content: View, Corner: View>: View {
    var title: String
    var spacing: Double
    var content: Content
    var corner: Corner

    init(_ title: String, spacing: Double = 10, @ViewBuilder content: () -> Content, @ViewBuilder corner: () -> Corner = { EmptyView() }) {
        (self.title, self.spacing, self.content, self.corner) = (title, spacing, content(), corner())
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Text(title).font(.ui(14, .semibold)).accessibilityAddTraits(.isHeader)
                Spacer(minLength: 8)
                corner
            }
            .frame(height: 20)
            VStack(alignment: .leading, spacing: spacing) { content }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A line of explanation.
struct Note: View {
    var text: String
    var ink = Theme.muted
    init(_ text: String, ink: Color = Theme.muted) { (self.text, self.ink) = (text, ink) }

    var body: some View {
        Text(text).font(.ui(12)).foregroundStyle(ink).lineSpacing(3).fixedSize(horizontal: false, vertical: true)
    }
}

/// A name and its value on one line, in the rail.
struct Fact<Value: View>: View {
    var name: String
    @ViewBuilder var value: Value

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(name).foregroundStyle(Theme.muted).frame(width: 92, alignment: .leading)
            value.frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.ui()).accessibilityElement(children: .combine)
    }
}

/// Names from the config, one to a line so a long one can wrap by itself.
struct Names: View {
    var all: [String]

    var body: some View {
        if all.isEmpty {
            Text("None").foregroundStyle(Theme.muted)
        } else {
            VStack(alignment: .leading, spacing: 7) {
                ForEach(all, id: \.self) { Text($0).font(.code()).textSelection(.enabled) }
            }
        }
    }
}

/// Something about the whole window that you should know first.
struct Banner: View {
    var text: String
    var ink = Theme.care
    var dismiss: (() -> Void)?

    var body: some View {
        HStack(spacing: 10) {
            Rectangle().fill(ink).frame(width: 9, height: 9).accessibilityHidden(true)
            Text(text).font(.ui()).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            if let dismiss { Button("Dismiss", action: dismiss).buttonStyle(FlatButton(look: .plain)) }
        }
        .foregroundStyle(Theme.text).padding(.horizontal, 12).padding(.vertical, 9)
        .background(ink.opacity(0.12), in: .rect(cornerRadius: 9))
        .padding(.horizontal, Measure.edge - 12).padding(.top, 10)
    }
}
