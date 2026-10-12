import SwiftUI

/// A small window with the same actions as the command line verbs.
struct HostApp: App {
    @StateObject private var model = HostModel()

    var body: some Scene {
        WindowGroup("ItsAlwaysDNS DNS Proxy") {
            HostView(model: model)
        }
    }
}

final class HostModel: ObservableObject {
    @Published var log = ""
    private lazy var controller = ExtensionController { [weak self] line in self?.append(line) }

    init() {
        DispatchQueue.main.async { self.refresh() }
    }

    private func append(_ line: String) {
        log += line + "\n"
    }

    private func report(_ error: Error?) {
        if let error { append("Error: \(error.localizedDescription)") }
    }

    func install() {
        controller.activate { [weak self] e in
            if e == nil { self?.enable() } else { self?.report(e) }
        }
    }
    func enable() { controller.enableProxy { [weak self] in self?.report($0) } }
    func disable() { controller.disableProxy { [weak self] in self?.report($0) } }
    func uninstall() {
        controller.removeProxy { [weak self] _ in
            self?.controller.deactivate { self?.report($0) }
        }
    }

    func refresh() {
        controller.extensionStatus { [weak self] e in
            self?.report(e)
            self?.controller.proxyStatus { self?.report($0) }
        }
    }
}

struct HostView: View {
    @ObservedObject var model: HostModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Hands DNS flows to the ItsAlwaysDNS daemon (127.0.0.1:53536).")
            HStack {
                Button("Install and enable") { model.install() }
                Button("Enable proxy") { model.enable() }
                Button("Disable proxy") { model.disable() }
                Button("Uninstall") { model.uninstall() }
                Spacer()
                Button("Refresh") { model.refresh() }
            }
            ScrollView {
                Text(model.log)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding()
        .frame(minWidth: 640, minHeight: 360)
    }
}
