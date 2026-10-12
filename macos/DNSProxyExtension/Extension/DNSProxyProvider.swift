import Foundation
import NetworkExtension

/// Hands every DNS flow (any app socket to UDP or TCP port 53) to the ItsAlwaysDNS daemon, which
/// routes by name and sends unrouted names on to the server the app was asking. The daemon's own
/// upstream queries, and every flow while the daemon is down, go straight to their server.
@objc(DNSProxyProvider)
final class DNSProxyProvider: NEDNSProxyProvider {
    private let state = RelayState()

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        proxyLog.notice("starting, pid \(getpid())")
        var done = false
        let finish: (RelaySettings, String) -> Void = { [state] settings, source in
            state.queue.async {
                guard !done else { return }
                done = true
                state.settings = settings
                state.startMonitoring()
                proxyLog.notice("started with settings from \(source, privacy: .public): \(settings.summary, privacy: .public)")
                completionHandler(nil)
            }
        }
        // NEDNSProxyProvider has no protocolConfiguration accessor, so read our own configuration.
        // If that fails or hangs, run with the defaults rather than not at all.
        NEDNSProxyManager.shared().loadFromPreferences { error in
            if let error {
                finish(RelaySettings(), "defaults (loading the configuration failed: \(error.localizedDescription))")
            } else {
                let config = NEDNSProxyManager.shared().providerProtocol?.providerConfiguration
                finish(RelaySettings(config), config == nil ? "defaults (no providerConfiguration)" : "providerConfiguration")
            }
        }
        state.queue.asyncAfter(deadline: .now() + 3) { finish(RelaySettings(), "defaults (loading the configuration timed out)") }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        // For the GlobalProtect coexistence test: reason 9 (configurationDisabled) right after
        // another DNS proxy starts means nesessionmanager deregistered us in its favour.
        proxyLog.notice("stopping: reason \(reason.rawValue) (\(Self.describe(reason), privacy: .public)), \(self.state.activeRelays) active flows")
        state.stopMonitoring()
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let meta = flow.metaData
        let app = meta.sourceAppSigningIdentifier
        let pid = Self.pid(fromAuditToken: meta.sourceAppAuditToken)
        let settings = state.settings
        let own = settings.bypassSigningIdentifiers.contains(app)
        let direct = own || !state.daemonAvailable
        switch flow {
        case let udp as NEAppProxyUDPFlow:
            proxyLog.debug("udp flow from \(app, privacy: .public) pid \(pid) -> \(direct ? "direct" : "daemon", privacy: .public)")
            UDPRelay(flow: udp, pid: pid, direct: direct, settings: settings, state: state).start()
        case let tcp as NEAppProxyTCPFlow:
            proxyLog.debug("tcp flow from \(app, privacy: .public) pid \(pid) to \(String(describing: tcp.remoteEndpoint), privacy: .public) -> \(direct ? "direct" : "daemon", privacy: .public)")
            TCPRelay(flow: tcp, pid: pid, direct: direct, settings: settings, state: state).start()
        default:
            // A DNS proxy can't decline a flow: returning false drops it.
            proxyLog.error("unexpected flow type \(String(describing: type(of: flow)), privacy: .public)")
            return false
        }
        return true
    }

    /// The pid inside an audit token (what `audit_token_to_pid()` reads: `val[5]`).
    static func pid(fromAuditToken token: Data?) -> pid_t {
        guard let token, token.count == MemoryLayout<audit_token_t>.size else { return 0 }
        let t = token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        return pid_t(bitPattern: t.val.5)
    }

    static func describe(_ reason: NEProviderStopReason) -> String {
        let names = [
            0: "none", 1: "userInitiated", 2: "providerFailed", 3: "noNetworkAvailable",
            4: "unrecoverableNetworkChange", 5: "providerDisabled", 6: "authenticationCanceled",
            7: "configurationFailed", 8: "idleTimeout", 9: "configurationDisabled",
            10: "configurationRemoved", 11: "superceded", 12: "userLogout", 13: "userSwitch",
            14: "connectionFailed", 15: "sleep", 16: "appUpdate", 17: "internalError",
        ]
        return names[reason.rawValue] ?? "unknown"
    }
}
