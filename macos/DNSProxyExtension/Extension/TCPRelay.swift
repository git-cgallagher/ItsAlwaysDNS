import Foundation
import Network
import NetworkExtension

/// Relays one TCP DNS flow. The app's stream is already length-prefixed DNS, so after the header
/// (framed mode) the bytes are copied unchanged in both directions.
final class TCPRelay {
    private let flow: NEAppProxyTCPFlow
    private let pid: pid_t
    private let direct: Bool
    private let settings: RelaySettings
    private let state: RelayState
    private let queue = DispatchQueue(label: "com.itsalwaysdns.dnsproxy.tcp")
    private var conn: NWConnection?
    private var closed = false

    init(flow: NEAppProxyTCPFlow, pid: pid_t, direct: Bool, settings: RelaySettings, state: RelayState) {
        self.flow = flow
        self.pid = pid
        self.direct = direct
        self.settings = settings
        self.state = state
    }

    func start() {
        state.retain(self)
        queue.async { [self] in
            guard let server = flow.remoteEndpoint as? NetworkExtension.NWHostEndpoint,
                  let port = Network.NWEndpoint.Port(server.port) else {
                proxyLog.error("tcp flow without a usable remote endpoint")
                close()
                return
            }
            if direct {
                connectDirect(to: server, port: port)
            } else {
                connectDaemon(server: server, port: port)
            }
        }
    }

    private func connectDaemon(server: NetworkExtension.NWHostEndpoint, port: Network.NWEndpoint.Port) {
        let c = NWConnection(
            host: Network.NWEndpoint.Host(settings.daemonHost),
            port: Network.NWEndpoint.Port(rawValue: settings.daemonPort)!,
            using: .tcp)
        var settled = false
        c.stateUpdateHandler = { [self] st in
            guard !settled else { return }
            switch st {
            case .ready:
                settled = true
                let header = settings.framed ? ProxyHeader.encode(host: server.hostname, port: server.port, pid: pid) : Data()
                begin(c, header: header)
            case .failed(let error), .waiting(let error):
                // Fail open: nothing has been read from the app yet, so connect it to its server.
                settled = true
                c.stateUpdateHandler = nil
                c.cancel()
                proxyLog.error("daemon failed (\(String(describing: error), privacy: .public)); sending this flow straight to its server")
                state.daemonFailed()
                connectDirect(to: server, port: port)
            default:
                break
            }
        }
        c.start(queue: queue)
    }

    private func connectDirect(to server: NetworkExtension.NWHostEndpoint, port: Network.NWEndpoint.Port) {
        connectFromReservedPort(host: server.hostname, port: port, tcp: true, range: settings.sourcePorts, queue: queue) { [self] c in
            guard let c else {
                close()
                return
            }
            begin(c, header: Data())
        }
    }

    private func begin(_ c: NWConnection, header: Data) {
        guard !closed else {
            c.cancel()
            return
        }
        conn = c
        c.stateUpdateHandler = { [self] st in
            if case .failed = st { close() }
        }
        if !header.isEmpty {
            c.send(content: header, completion: .idempotent)
        }
        flow.open(withLocalEndpoint: nil) { [self] error in
            queue.async { [self] in
                if let error {
                    proxyLog.error("tcp flow open failed: \(error.localizedDescription, privacy: .public)")
                    close()
                    return
                }
                appToServer()
                serverToApp()
            }
        }
    }

    private func appToServer() {
        flow.readData { [self] data, error in
            queue.async { [self] in
                guard let conn, !closed else { return }
                if error != nil {
                    close()
                    return
                }
                guard let data, !data.isEmpty else {
                    // The app finished sending; pass the half-close on and keep reading replies.
                    conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
                    return
                }
                conn.send(content: data, completion: .contentProcessed { [self] error in
                    if error != nil { close() } else { appToServer() }
                })
            }
        }
    }

    private func serverToApp() {
        guard let conn else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [self] data, _, isComplete, error in
            guard !closed else { return }
            guard let data, !data.isEmpty else {
                if isComplete || error != nil { close() } else { serverToApp() }
                return
            }
            flow.write(data) { [self] writeError in
                queue.async { [self] in
                    if writeError != nil || isComplete || error != nil { close() } else { serverToApp() }
                }
            }
        }
    }

    private func close() {
        guard !closed else { return }
        closed = true
        conn?.cancel()
        conn = nil
        flow.closeReadWithError(nil)
        flow.closeWriteWithError(nil)
        state.release(self)
    }
}
