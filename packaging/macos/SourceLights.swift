import AppKit
import Combine
import QuartzCore
import SwiftUI
import os

enum ActivitySource: String {
    case host = "Host"
    case models = "Models"
}

let activityLog = Logger(subsystem: "dev.agentdog.desktop", category: "source-activity")

// A transient, non-replaying event. Rebuilding the header or opening a window
// must never replay a previous observation.
final class SourceActivity {
    let completed = PassthroughSubject<ActivitySource, Never>()
    private(set) var lastModelScan: Date?

    func record(_ source: ActivitySource) {
        if source == .models { lastModelScan = Date() }
        activityLog.debug("completed \(source.rawValue, privacy: .public)")
        completed.send(source)
    }
}

final class PulseHost: NSView {
    private var subscription: AnyCancellable?
    private var pendingCleanup: DispatchWorkItem?
    private let halo = CAShapeLayer()

    init(source: ActivitySource, activity: SourceActivity) {
        super.init(frame: .zero)
        wantsLayer = true
        halo.strokeColor = NSColor(calibratedRed: 0.62, green: 0.93, blue: 0.81, alpha: 1).cgColor
        halo.frame = CGRect(x: 0, y: 0, width: 18, height: 18)
        halo.path = CGPath(ellipseIn: CGRect(x: 2, y: 2, width: 14, height: 14), transform: nil)
        halo.fillColor = nil
        halo.lineWidth = 2
        halo.opacity = 0
        layer?.addSublayer(halo)
        subscription = activity.completed.filter { $0 == source }.sink { [weak self] _ in
            guard let self = self, self.window?.occlusionState.contains(.visible) == true,
                  !self.isHiddenOrHasHiddenAncestor,
                  !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion else { return }
            let pulse = CAKeyframeAnimation(keyPath: "opacity")
            pulse.values = [0, 1, 0]
            pulse.keyTimes = [0, 0.22, 1]
            pulse.duration = 0.23
            self.pendingCleanup?.cancel()
            self.halo.add(pulse, forKey: "completion")
            // A culled layer may retain an expired animation. Remove it once,
            // including when the window is hidden partway through the pulse.
            let cleanup = DispatchWorkItem { [weak self] in
                self?.halo.removeAnimation(forKey: "completion")
                self?.pendingCleanup = nil
            }
            self.pendingCleanup = cleanup
            DispatchQueue.main.asyncAfter(deadline: .now() + pulse.duration, execute: cleanup)
            activityLog.debug("pulse \(source.rawValue, privacy: .public)")
        }
    }

    required init?(coder: NSCoder) { nil }
}

private struct PulseOverlay: NSViewRepresentable {
    let source: ActivitySource
    let activity: SourceActivity
    func makeNSView(context: Context) -> PulseHost { PulseHost(source: source, activity: activity) }
    func updateNSView(_ view: PulseHost, context: Context) {}
}

struct SourceLight: View {
    let label: String
    let status: String
    let symbol: String
    let color: Color
    var source: ActivitySource?
    let activity: SourceActivity

    var body: some View {
        HStack(spacing: 4) {
            ZStack {
                Image(systemName: symbol).font(.system(size: 10, weight: .bold)).foregroundColor(color)
                if let source = source { PulseOverlay(source: source, activity: activity) }
            }.frame(width: 18, height: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(label).font(.caption).fontWeight(.semibold)
                Text(status).font(.caption2).foregroundColor(.white.opacity(0.8))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(label + ", " + status))
    }
}
