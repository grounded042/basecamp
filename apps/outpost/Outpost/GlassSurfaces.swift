import SwiftUI

private let glassCornerRadius: CGFloat = 22

extension View {
    func glassTileStyle() -> some View {
        buttonStyle(.glass)
            .buttonBorderShape(.roundedRectangle(radius: glassCornerRadius))
    }

    func glassPanelStyle() -> some View {
        foregroundStyle(.primary)
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .glassEffect(.regular, in: .rect(cornerRadius: glassCornerRadius))
    }
}

struct GlassTileLabel<Content: View>: View {
    var indicator = "chevron.right"
    @ViewBuilder let content: Content

    var body: some View {
        HStack(spacing: 12) {
            content
            Spacer(minLength: 8)
            Image(systemName: indicator)
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
        }
        .foregroundStyle(.primary)
        .frame(minHeight: 64)
        .padding(.horizontal, 8)
    }
}
