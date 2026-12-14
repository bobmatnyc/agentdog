import AppKit

final class HealthWindow: NSObject, NSApplicationDelegate {
    private let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 640, height: 430),
                                  styleMask: [.titled, .closable, .miniaturizable, .resizable],
                                  backing: .buffered, defer: false)
    private let report = NSTextView()
    private let refresh = NSButton(title: "Refresh", target: nil, action: nil)

    func applicationDidFinishLaunching(_ notification: Notification) {
        window.title = "AgentDog · Laptop health"
        window.minSize = NSSize(width: 430, height: 280)
        window.isReleasedWhenClosed = false
        guard let content = window.contentView else { return }
        let title = NSTextField(labelWithString: "Laptop health")
        title.font = .systemFont(ofSize: 22, weight: .semibold)
        refresh.target = self
        refresh.action = #selector(readHealth)
        report.isEditable = false
        report.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        report.autoresizingMask = [.width]
        report.textContainerInset = NSSize(width: 10, height: 10)
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.documentView = report
        for view in [title, refresh, scroll] {
            view.translatesAutoresizingMaskIntoConstraints = false
            content.addSubview(view)
        }
        NSLayoutConstraint.activate([
            title.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            title.topAnchor.constraint(equalTo: content.topAnchor, constant: 18),
            refresh.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            refresh.centerYAnchor.constraint(equalTo: title.centerYAnchor),
            scroll.topAnchor.constraint(equalTo: title.bottomAnchor, constant: 14),
            scroll.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            scroll.bottomAnchor.constraint(equalTo: content.bottomAnchor)
        ])
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        readHealth()
    }

    @objc private func readHealth() {
        refresh.isEnabled = false
        report.string = "Reading local health…"
        DispatchQueue.global(qos: .userInitiated).async {
            let process = Process()
            process.executableURL = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/agentdog")
            process.arguments = ["health", "--text"]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = pipe
            let result: String
            do {
                try process.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()
                let text = String(decoding: data, as: UTF8.self)
                result = process.terminationStatus == 0 ? text : "Health check failed.\n" + text
            } catch {
                result = error.localizedDescription
            }
            DispatchQueue.main.async {
                self.report.string = result
                self.refresh.isEnabled = true
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

let app = NSApplication.shared
let delegate = HealthWindow()
app.delegate = delegate
app.setActivationPolicy(.regular)
let menu = NSMenu()
let item = NSMenuItem()
menu.addItem(item)
let actions = NSMenu()
actions.addItem(withTitle: "Quit AgentDog", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
item.submenu = actions
app.mainMenu = menu
app.run()
