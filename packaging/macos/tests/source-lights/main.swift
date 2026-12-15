// Run on an unlocked Mac with Reduce Motion off. Compile with SourceLights.swift.
import AppKit
import QuartzCore

let app = NSApplication.shared
app.setActivationPolicy(.regular)
app.finishLaunching()
let activity = SourceActivity()
let window = NSWindow(contentRect: NSRect(x: 200, y: 200, width: 120, height: 60),
                      styleMask: [.titled], backing: .buffered, defer: false)
let host = PulseHost(source: .host, activity: activity)
let models = PulseHost(source: .models, activity: activity)
for (i, indicator) in [host, models].enumerated() {
    indicator.frame = NSRect(x: 20*i, y: 0, width: 18, height: 18)
    window.contentView!.addSubview(indicator)
}
func animations(_ view: PulseHost) -> [String] {
    view.layer!.sublayers!.flatMap { $0.animationKeys() ?? [] }
}
window.center()
window.makeKeyAndOrderFront(nil)
app.activate(ignoringOtherApps: true)
func checkPulse(_ source: ActivitySource, then next: @escaping () -> Void) {
    activity.record(source)
    let target = source == .host ? host : models
    let other = source == .host ? models : host
    precondition(animations(target) == ["completion"] && animations(other).isEmpty)
    let pulse = target.layer!.sublayers!.first!.animation(forKey: "completion")!
    precondition(pulse.duration == 0.23 && pulse.repeatCount == 0 && pulse.isRemovedOnCompletion)
    CATransaction.flush()
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.09) {
        let opacity = target.layer!.sublayers!.first!.presentation()?.opacity ?? 0
        precondition(opacity > 0, "Completion halo did not become visible")
    }
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
        precondition(animations(host).isEmpty && animations(models).isEmpty)
        next()
    }
}
DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
    precondition(window.occlusionState.contains(.visible))
    precondition(!NSWorkspace.shared.accessibilityDisplayShouldReduceMotion)
    precondition(animations(host).isEmpty && animations(models).isEmpty)
    checkPulse(.host) {
        checkPulse(.models) {
            window.orderOut(nil)
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                activity.record(.host)
                activity.record(.models)
                precondition(animations(host).isEmpty && animations(models).isEmpty)
                print("Source isolation, finite pulse, idle layers and hidden-window suppression passed")
                app.terminate(nil)
            }
        }
    }
}
app.run()
