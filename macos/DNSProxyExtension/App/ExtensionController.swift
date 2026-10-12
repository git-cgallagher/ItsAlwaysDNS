import Foundation
import NetworkExtension
import SystemExtensions

/// Activates the system extension (OSSystemExtensionRequest) and installs the DNS proxy
/// configuration (NEDNSProxyManager). Callbacks arrive on the main queue.
final class ExtensionController: NSObject, OSSystemExtensionRequestDelegate {
    typealias Done = (Error?) -> Void

    let extensionID: String
    private let say: (String) -> Void
    private var requests: [OSSystemExtensionRequest: Done] = [:]
    private var found: [OSSystemExtensionRequest: [OSSystemExtensionProperties]] = [:]

    init(say: @escaping (String) -> Void) {
        extensionID = Bundle.main.object(forInfoDictionaryKey: "ItsAlwaysDNSExtensionIdentifier") as? String
            ?? "com.itsalwaysdns.proxy.extension"
        self.say = say
    }

    /// The daemon's code-signing identifiers (`codesign -s -` names a binary after its file).
    static let defaultBypass = ["itsalwaysdns", "com.itsalwaysdns.daemon"]

    /// providerConfiguration defaults; see RelaySettings in the extension for every key.
    static func providerConfiguration(
        port: Int = 53536, framed: Bool = true, bypass: [String] = ExtensionController.defaultBypass
    ) -> [String: Any] {
        [
            "daemonHost": "127.0.0.1",
            "daemonPort": port,
            "framed": framed,
            "bypassSigningIdentifiers": bypass,
            "sourcePorts": "30000-30999",
        ]
    }

    // MARK: system extension

    func activate(_ done: @escaping Done) {
        say("Activating \(extensionID)…")
        submit(.activationRequest(forExtensionWithIdentifier: extensionID, queue: .main), done)
    }

    func deactivate(_ done: @escaping Done) {
        say("Deactivating \(extensionID)…")
        submit(.deactivationRequest(forExtensionWithIdentifier: extensionID, queue: .main), done)
    }

    func extensionStatus(_ done: @escaping Done) {
        submit(.propertiesRequest(forExtensionWithIdentifier: extensionID, queue: .main), done)
    }

    private func submit(_ request: OSSystemExtensionRequest, _ done: @escaping Done) {
        request.delegate = self
        requests[request] = done
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        say("Replacing \(existing.bundleShortVersion) (\(existing.bundleVersion)) with \(ext.bundleShortVersion) (\(ext.bundleVersion)).")
        return .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        say("Waiting for approval: System Settings → General → Login Items & Extensions → Network Extensions "
            + "(macOS 13–14: Privacy & Security, \"System software … was blocked\"). An MDM System Extensions "
            + "payload approves it silently.")
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        found[request] = properties
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        if let props = found.removeValue(forKey: request) {
            if props.isEmpty { say("System extension: not installed.") }
            for p in props {
                var flags: [String] = []
                if p.isEnabled { flags.append("enabled") }
                if p.isAwaitingUserApproval { flags.append("awaiting approval") }
                if p.isUninstalling { flags.append("uninstalling") }
                say("System extension \(p.bundleShortVersion) (\(p.bundleVersion)): \(flags.isEmpty ? "installed, not enabled" : flags.joined(separator: ", ")).")
            }
        } else {
            say(result == .willCompleteAfterReboot ? "Done; takes effect after a restart." : "Done.")
        }
        requests.removeValue(forKey: request)?(nil)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        found.removeValue(forKey: request)
        requests.removeValue(forKey: request)?(error)
    }

    // MARK: DNS proxy configuration

    func enableProxy(configuration: [String: Any] = providerConfiguration(), _ done: @escaping Done) {
        let manager = NEDNSProxyManager.shared()
        manager.loadFromPreferences { [self] error in
            if let error { return done(error) }
            let proto = manager.providerProtocol ?? NEDNSProxyProviderProtocol()
            proto.providerBundleIdentifier = extensionID
            proto.serverAddress = "127.0.0.1"
            proto.providerConfiguration = configuration
            manager.providerProtocol = proto
            manager.localizedDescription = "ItsAlwaysDNS"
            manager.isEnabled = true
            say("Saving the DNS proxy configuration (macOS asks to allow it the first time)…")
            manager.saveToPreferences { error in
                if error == nil { self.say("DNS proxy enabled.") }
                done(error)
            }
        }
    }

    func disableProxy(_ done: @escaping Done) {
        let manager = NEDNSProxyManager.shared()
        manager.loadFromPreferences { [self] error in
            if let error { return done(error) }
            manager.isEnabled = false
            manager.saveToPreferences { error in
                if error == nil { self.say("DNS proxy disabled (configuration kept).") }
                done(error)
            }
        }
    }

    func removeProxy(_ done: @escaping Done) {
        let manager = NEDNSProxyManager.shared()
        manager.loadFromPreferences { [self] error in
            if let error { return done(error) }
            manager.removeFromPreferences { error in
                if error == nil { self.say("DNS proxy configuration removed.") }
                done(error)
            }
        }
    }

    func proxyStatus(_ done: @escaping Done) {
        let manager = NEDNSProxyManager.shared()
        manager.loadFromPreferences { [self] error in
            if let error { return done(error) }
            if let proto = manager.providerProtocol {
                say("DNS proxy configuration: \(manager.isEnabled ? "enabled" : "disabled"), provider \(proto.providerBundleIdentifier ?? "?"), "
                    + "providerConfiguration \(proto.providerConfiguration ?? [:]).")
            } else {
                say("DNS proxy configuration: none.")
            }
            done(nil)
        }
    }
}
