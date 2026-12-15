import AppKit
import SwiftUI
import LocalAuthentication

private let teal = Color(red: 0.09, green: 0.49, blue: 0.45)
private let mint = Color(red: 0.62, green: 0.93, blue: 0.81)
private let navy = Color(red: 0.07, green: 0.15, blue: 0.20)
private let timeFormat: DateFormatter = {
    let formatter = DateFormatter()
    formatter.timeStyle = .medium
    return formatter
}()

struct Measurement: Decodable {
    let name: String
    let value: Double?
    let status: String
}
struct Snapshot: Decodable {
    let measurements: [Measurement]
    let os_version: String
    let arch: String
    let collected_at: String
    var available: Int { measurements.filter { $0.status == "ok" }.count }
    func value(_ name: String) -> Double? {
        measurements.first { $0.name == name && $0.status == "ok" }?.value
    }
}
struct ModelReport: Decodable {
    struct Model: Decodable {
        let model: String?
        let source: String
        let prompts: Int?
        let counts: String?
    }
    struct Source: Decodable { let source: String; let status: String }
    let models: [Model]
    let sources: [Source]
}
struct Observation: Identifiable {
    let id = UUID()
    let date = Date()
    let icon: String
    let title: String
    let detail: String
}
final class Monitor: ObservableObject {
    @Published var snapshot: Snapshot?
    @Published var models: ModelReport?
    @Published var events: [Observation] = []
    @Published var reading = false
    @Published var scanning = false
    @Published var healthError: String?
    @Published var modelError: String?
    @Published var interval = UserDefaults.standard.object(forKey: "refreshSeconds") as? Int ?? 60
    let activity = SourceActivity()
    private var timer: Timer?

    private func read<T: Decodable>(_ command: String, as: T.Type, completion: @escaping (Result<T, Error>) -> Void) {
        DispatchQueue.global(qos: .utility).async {
            let result = Result<T, Error> {
                let task = Process()
                task.executableURL = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/agentdog")
                task.arguments = [command, "--json"]
                let output = Pipe()
                task.standardOutput = output
                task.standardError = FileHandle.nullDevice
                try task.run()
                activityLog.debug("collector started \(command, privacy: .public)")
                let data = output.fileHandleForReading.readDataToEndOfFile()
                task.waitUntilExit()
                guard task.terminationStatus == 0 else { throw NSError(domain: "AgentDog", code: Int(task.terminationStatus)) }
                return try JSONDecoder().decode(T.self, from: data)
            }
            DispatchQueue.main.async { completion(result) }
        }
    }
    func observe(_ icon: String, _ title: String, _ detail: String) {
        events.insert(Observation(icon: icon, title: title, detail: detail), at: 0)
        events = Array(events.prefix(12))
    }
    func refresh() {
        guard !reading else { return }
        reading = true
        read("health", as: Snapshot.self) { result in
            self.reading = false
            switch result {
            case .success(let sample):
                self.snapshot = sample
                self.activity.record(.host)
                self.healthError = nil
                self.observe("waveform.path.ecg", "Host health sampled", "\(sample.available) of \(sample.measurements.count) readings available")
            case .failure:
                self.healthError = "Health check unavailable"
                self.observe("exclamationmark.triangle", "Health check failed", "Refresh to retry the local collector.")
            }
        }
    }
    func scan() {
        guard !scanning else { return }
        scanning = true
        read("models", as: ModelReport.self) { result in
            self.scanning = false
            switch result {
            case .success(let report):
                self.modelError = nil
                self.activity.record(.models)
                self.models = report
                self.observe("cpu", "Model scan completed", "\(report.models.count) model records from local sources")
            case .failure:
                self.modelError = "Model scan unavailable"
                self.observe("exclamationmark.triangle", "Model scan failed", "Scan again to retry.")
            }
        }
    }
    func schedule() {
        timer?.invalidate()
        if interval > 0 {
            timer = Timer.scheduledTimer(withTimeInterval: Double(interval), repeats: true) { [weak self] _ in self?.refresh() }
        }
    }
    func setInterval(_ value: Int) {
        interval = value
        UserDefaults.standard.set(value, forKey: "refreshSeconds")
        schedule()
        observe("lock.shield", "Settings saved", value == 0 ? "Manual refresh" : "Refresh every \(value) seconds")
    }
}

struct Metric: View {
    let label: String
    let value: String
    let detail: String
    let fraction: Double?
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label).font(.caption).foregroundColor(.secondary)
            Text(value).font(.system(size: 21, weight: .semibold, design: .rounded))
            Text(detail).font(.caption2).foregroundColor(.secondary)
            GeometryReader { proxy in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.secondary.opacity(0.16))
                    Capsule().fill(teal).frame(width: proxy.size.width * CGFloat(min(1, max(0, fraction ?? 0))))
                }
            }.frame(height: 4)
        }.frame(maxWidth: .infinity, alignment: .leading).padding(10)
         .background(Color.secondary.opacity(0.08)).cornerRadius(9)
    }
}

struct Panel: View {
    @ObservedObject var monitor: Monitor
    @State private var settings = false
    @State private var expanded = false
    @State private var showGaps = false
    private var sample: Snapshot? { monitor.snapshot }
    private var total: Int { sample?.measurements.count ?? 0 }
    private var available: Int { sample?.available ?? 0 }
    private var headline: String {
        if monitor.healthError != nil { return "Collector unavailable" }
        if total == 0 { return "Checking laptop…" }
        return available == total ? "Monitoring" : "Partial coverage"
    }
    private var header: some View {
        VStack(spacing: 14) {
            HStack {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 34, height: 34)
                Text("AgentDog").font(.system(size: 19, weight: .semibold))
                Spacer()
                Button(action: { settings = true }) { Label("Settings", systemImage: "lock") }
                    .buttonStyle(PlainButtonStyle()).padding(7).overlay(RoundedRectangle(cornerRadius: 7).stroke(Color.white.opacity(0.35)))
            }
            HStack {
                VStack(alignment: .leading, spacing: 5) {
                    Text(headline).font(.system(size: 30, weight: .bold))
                    Text(monitor.healthError ?? (monitor.interval == 0 ? "Local host checks · manual refresh" : "Local host checks · every \(monitor.interval)s"))
                        .font(.callout).foregroundColor(.white.opacity(0.78))
                }
                Spacer()
                ZStack {
                    Circle().stroke(Color.white.opacity(0.16), lineWidth: 5)
                    Circle().trim(from: 0, to: total == 0 ? 0 : CGFloat(available)/CGFloat(total))
                        .stroke(mint, style: StrokeStyle(lineWidth: 5, lineCap: .round)).rotationEffect(.degrees(-90))
                    VStack(spacing: 0) {
                        Text("\(available)/\(total)").font(.system(size: 15, weight: .bold, design: .rounded))
                        Text("readings").font(.caption2)
                    }
                }.frame(width: 66, height: 66)
            }
            Rectangle().fill(Color.white.opacity(0.15)).frame(height: 1)
            HStack(spacing: 6) {
                SourceLight(label: "Host", status: hostLightStatus,
                            symbol: monitor.healthError != nil ? "exclamationmark.triangle" : sample == nil ? "circle" : "circle.fill",
                            color: monitor.healthError != nil ? .orange : mint, source: .host, activity: monitor.activity)
                SourceLight(label: "Models", status: modelLightStatus,
                            symbol: monitor.modelError != nil ? "exclamationmark.triangle" : monitor.scanning ? "circle.lefthalf.fill" : monitor.models == nil ? "circle" : "circle.fill",
                            color: monitor.modelError != nil ? .orange : mint, source: .models, activity: monitor.activity)
                SourceLight(label: "Enforcement", status: "Unverified", symbol: "minus",
                            color: .white.opacity(0.65), activity: monitor.activity)
            }
        }.foregroundColor(.white).padding(18).background(navy)
    }
    private var hostLightStatus: String {
        if monitor.reading { return "Sampling" }
        if monitor.healthError != nil { return "Unavailable" }
        guard let stamp = sample?.collected_at, let date = ISO8601DateFormatter().date(from: stamp) else { return "Waiting" }
        return timeFormat.string(from: date)
    }
    private var modelLightStatus: String {
        if monitor.scanning { return "Scanning" }
        if monitor.modelError != nil { return "Unavailable" }
        return monitor.activity.lastModelScan.map { timeFormat.string(from: $0) } ?? "On demand"
    }
    private func bytes(_ value: Double?) -> String {
        guard let value = value else { return "—" }
        return ByteCountFormatter.string(fromByteCount: Int64(value), countStyle: .file)
    }
    private func ratio(_ value: Double?, _ total: Double?) -> Double? {
        guard let v = value, let t = total, t > 0 else { return nil }
        return v/t
    }
    private var metrics: some View {
        let load = sample?.value("load.avg_1m")
        let cores = sample?.value("cpu.logical_count")
        let memory = sample?.value("memory.available_bytes")
        let disk = sample?.value("fs.root.free_bytes")
        return VStack(alignment: .leading, spacing: 9) {
            HStack { Text("Host health").font(.headline); Spacer()
                Button(action: monitor.refresh) { Image(systemName: "arrow.clockwise") }.help("Refresh now").disabled(monitor.reading)
            }
            HStack(spacing: 8) {
                Metric(label: "Load average", value: load.map { String(format: "%.2f", $0) } ?? "—", detail: cores.map { "\(Int($0)) logical CPUs" } ?? "1 minute", fraction: ratio(load,cores))
                Metric(label: "Memory available", value: bytes(memory), detail: "of " + bytes(sample?.value("memory.total_bytes")), fraction: ratio(memory,sample?.value("memory.total_bytes")))
                Metric(label: "Disk free", value: bytes(disk), detail: "of " + bytes(sample?.value("fs.root.total_bytes")), fraction: ratio(disk,sample?.value("fs.root.total_bytes")))
            }
            if let sample = sample, sample.available < total {
                DisclosureGroup("\(total - available) unavailable readings", isExpanded: $showGaps) {
                    Text(sample.measurements.filter { $0.status != "ok" }.map { $0.name }.joined(separator: " · ")).frame(maxWidth: .infinity, alignment: .leading)
                }.font(.caption).foregroundColor(.secondary)
            }
        }
    }
    private var activity: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Recent activity").font(.headline)
            ForEach(monitor.events.prefix(4)) { event in
                HStack {
                    Image(systemName: event.icon).foregroundColor(teal).frame(width: 29, height: 29).background(teal.opacity(0.12)).cornerRadius(7)
                    VStack(alignment: .leading) { Text(event.title).fontWeight(.medium); Text(event.detail).font(.caption).foregroundColor(.secondary) }
                    Spacer()
                    Text(timeFormat.string(from: event.date)).font(.caption).foregroundColor(.secondary)
                }
            }
        }
    }
    var body: some View {
        VStack(spacing: 0) {
            header
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    metrics
                    Divider()
                    HStack { Label("Model activity", systemImage:"cpu").font(.headline); Spacer()
                        Button(monitor.scanning ? "Scanning…" : "Scan models", action: monitor.scan).disabled(monitor.scanning)
                    }
                    if let error = monitor.modelError { Text(error).foregroundColor(.secondary) }
                    if let report = monitor.models {
                        if report.models.isEmpty { Text("No model records reported.").font(.callout) }
                        ForEach(Array(report.models.enumerated()), id: \.offset) { _, model in
                            HStack {
                                VStack(alignment: .leading) { Text(model.model ?? "Unattributed model"); Text(model.source).font(.caption).foregroundColor(.secondary) }
                                Spacer()
                                Text(model.prompts.map { "\($0) prompts" } ?? "Usage unknown").font(.caption)
                                if model.counts == "partial" { Text("Partial").font(.caption) }
                            }
                        }
                        ForEach(Array(report.sources.enumerated()), id: \.offset) { _, source in
                            Text("\(source.source) · \(source.status)").font(.caption).foregroundColor(.secondary)
                        }
                    } else { Text("Scan local agent records and model runtimes on demand.").font(.callout).foregroundColor(.secondary) }
                    Divider()
                    DisclosureGroup("Enforcement coverage", isExpanded: $expanded) {
                        VStack(alignment: .leading, spacing: 5) {
                            Text("Git hooks · unverified")
                            Text("OSS projects · unverified")
                            Text("Harness tools · unverified")
                            Text("This build does not report enforcement state.").font(.caption).foregroundColor(.secondary)
                        }.frame(maxWidth: .infinity, alignment: .leading).padding(.top, 5)
                    }
                    Divider()
                    activity
                }.padding(16).frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            HStack { Text("AgentDog \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.8.1")"); Spacer(); Text(sample.map { "macOS \($0.os_version) · \($0.arch)" } ?? "Local collector") }
                .font(.caption).foregroundColor(.secondary).padding(10)
        }.sheet(isPresented: $settings) { Preferences(monitor: monitor, close: { settings = false }) }
    }
}

struct Preferences: View {
    @ObservedObject var monitor: Monitor
    let close: () -> Void
    @State private var unlocked = false
    @State private var authenticating = false
    @State private var interval = 60
    @State private var message = ""
    @State private var context = LAContext()
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(unlocked ? "Settings unlocked" : "Settings locked", systemImage: unlocked ? "lock.open" : "lock.shield").font(.title2)
            Text("Host refresh interval").font(.headline)
            Picker("Interval", selection: $interval) {
                Text("Manual").tag(0); Text("Every minute").tag(60); Text("Every five minutes").tag(300)
            }.labelsHidden().disabled(!unlocked)
            if !message.isEmpty { Text(message).font(.caption) }
            HStack {
                Button("Close", action: close); Spacer()
                if unlocked { Button("Save and lock") { monitor.setInterval(interval); close() } }
                else { Button("Unlock settings") {
                    authenticating = true
                    context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "change AgentDog monitoring settings") { ok, _ in
                        DispatchQueue.main.async {
                            authenticating = false; unlocked = ok
                            message = ok ? "" : "Settings remain locked."
                        }
                    }
                }.disabled(authenticating) }
            }
        }.frame(width: 310).padding(22).onAppear { interval = monitor.interval }.onDisappear { context.invalidate() }
    }
}

final class DashboardApp: NSObject, NSApplicationDelegate {
    let monitor = Monitor()
    private var window: NSWindow?
    func applicationDidFinishLaunching(_ notification: Notification) {
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 464, height: 670),
                         styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        w.title = "AgentDog · Status"
        w.contentView = NSHostingView(rootView: Panel(monitor: monitor))
        w.setContentSize(NSSize(width: 464, height: 670))
        w.minSize = NSSize(width: 412, height: 480)
        w.center(); w.makeKeyAndOrderFront(nil); window = w
        NSApp.activate(ignoringOtherApps: true)
        monitor.refresh(); monitor.schedule()
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

let app = NSApplication.shared
let delegate = DashboardApp()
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
