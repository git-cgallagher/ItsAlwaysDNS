import Foundation
import Network
import NetworkExtension

/// Relays one UDP DNS flow. One app socket can send to several servers, so each datagram carries
/// its own original server: to the daemon in the header, and back to the app as `sentBy`.
final class UDPRelay {
    private let flow: NEAppProxyUDPFlow
    private let pid: pid_t
    private var direct: Bool
    private let settings: RelaySettings
    private let state: RelayState
    private let queue = DispatchQueue(label: "com.itsalwaysdns.dnsproxy.udp")
    private var closed = false

    /// One socket to the daemon for the whole flow.
    private var daemon: NWConnection?
    /// Original servers by the header bytes the daemon echoes, so a reply is written back as
    /// coming from the server the app asked. Unframed mode has one empty key: last server wins.
    private var servers: [Data: NetworkExtension.NWHostEndpoint] = [:]

    /// Direct sockets, one per original server, and datagrams waiting for theirs to connect.
    private var directConnections: [String: NWConnection] = [:]
    private var directWaiting: [String: [Data]] = [:]

    init(flow: NEAppProxyUDPFlow, pid: pid_t, direct: Bool, settings: RelaySettings, state: RelayState) {
        self.flow = flow
        self.pid = pid
        self.direct = direct
        self.settings = settings
        self.state = state
    }

    func start() {
        state.retain(self)
        flow.open(withLocalEndpoint: nil) { [self] error in
            queue.async { [self] in
                if let error {
                    proxyLog.error("udp flow open failed: \(error.localizedDescription, privacy: .public)")
                    close()
                    return
                }
                readFromApp()
            }
        }
    }

    private func readFromApp() {
        flow.readDatagrams { [self] datagrams, endpoints, error in
            queue.async { [self] in
                guard !closed else { return }
                if let error {
                    proxyLog.debug("udp flow read ended: \(error.localizedDescription, privacy: .public)")
                    close()
                    return
                }
                // nil or empty: the app closed its socket.
                guard let datagrams, let endpoints, !datagrams.isEmpty else {
                    close()
                    return
                }
                for (datagram, endpoint) in zip(datagrams, endpoints) {
                    guard let server = endpoint as? NetworkExtension.NWHostEndpoint else { continue }
                    if direct || !state.daemonAvailable {
                        sendDirect(datagram, to: server)
                    } else {
                        sendToDaemon(datagram, for: server)
                    }
                }
                readFromApp()
            }
        }
    }

    // MARK: daemon

    private func sendToDaemon(_ datagram: Data, for server: NetworkExtension.NWHostEndpoint) {
        let header = settings.framed ? ProxyHeader.encode(host: server.hostname, port: server.port, pid: pid) : Data()
        servers[header] = server
        daemonConnection().send(content: header + datagram, completion: .contentProcessed { [self] error in
            if let error { daemonFailed(error, resending: datagram, for: server) }
        })
    }

    private func daemonConnection() -> NWConnection {
        if let daemon { return daemon }
        let conn = NWConnection(
            host: Network.NWEndpoint.Host(settings.daemonHost),
            port: Network.NWEndpoint.Port(rawValue: settings.daemonPort)!,
            using: .udp)
        conn.stateUpdateHandler = { [self] st in
            switch st {
            case .failed(let error), .waiting(let error): daemonFailed(error)
            default: break
            }
        }
        daemon = conn
        conn.start(queue: queue)
        receiveFromDaemon(conn)
        return conn
    }

    private func receiveFromDaemon(_ conn: NWConnection) {
        conn.receiveMessage { [self] data, _, _, error in
            guard !closed, conn === daemon else { return }
            if let error {
                daemonFailed(error)
                return
            }
            if let data, !data.isEmpty {
                let headerLength = settings.framed ? ProxyHeader.length(of: data) : 0
                if let headerLength, let server = servers[Data(data.prefix(headerLength))] {
                    writeToApp(Data(data.dropFirst(headerLength)), from: server)
                } else {
                    proxyLog.error("dropping a reply from the daemon that matches no request")
                }
            }
            receiveFromDaemon(conn)
        }
    }

    /// The daemon went away (typically "connection refused"). Fail open: this flow, and new flows
    /// for a few seconds, go straight to their servers. The app's retry gets answered that way.
    private func daemonFailed(_ error: NWError, resending datagram: Data? = nil, for server: NetworkExtension.NWHostEndpoint? = nil) {
        guard !closed, !direct else { return }
        proxyLog.error("daemon failed (\(String(describing: error), privacy: .public)); sending this flow straight to its servers")
        state.daemonFailed()
        direct = true
        daemon?.cancel()
        daemon = nil
        if let datagram, let server { sendDirect(datagram, to: server) }
    }

    // MARK: direct

    private func sendDirect(_ datagram: Data, to server: NetworkExtension.NWHostEndpoint) {
        let key = "\(server.hostname)|\(server.port)"
        if let conn = directConnections[key] {
            conn.send(content: datagram, completion: .idempotent)
            return
        }
        if directWaiting[key] != nil {
            directWaiting[key]?.append(datagram)
            return
        }
        guard let port = Network.NWEndpoint.Port(server.port) else { return }
        directWaiting[key] = [datagram]
        connectFromReservedPort(host: server.hostname, port: port, tcp: false, range: settings.sourcePorts, queue: queue) { [self] conn in
            let waiting = directWaiting.removeValue(forKey: key) ?? []
            guard let conn, !closed else {
                conn?.cancel()
                return
            }
            directConnections[key] = conn
            conn.stateUpdateHandler = { [self] st in
                if case .failed = st { directConnections.removeValue(forKey: key)?.cancel() }
            }
            for d in waiting { conn.send(content: d, completion: .idempotent) }
            receiveDirect(conn, from: server)
        }
    }

    private func receiveDirect(_ conn: NWConnection, from server: NetworkExtension.NWHostEndpoint) {
        conn.receiveMessage { [self] data, _, _, error in
            guard !closed, error == nil else { return }
            if let data, !data.isEmpty { writeToApp(data, from: server) }
            receiveDirect(conn, from: server)
        }
    }

    // MARK: app

    private func writeToApp(_ response: Data, from server: NetworkExtension.NWHostEndpoint) {
        flow.writeDatagrams([response], sentBy: [server]) { [self] error in
            guard let error else { return }
            queue.async { [self] in
                proxyLog.debug("udp flow write failed: \(error.localizedDescription, privacy: .public)")
                close()
            }
        }
    }

    private func close() {
        guard !closed else { return }
        closed = true
        daemon?.cancel()
        daemon = nil
        for conn in directConnections.values { conn.cancel() }
        directConnections.removeAll()
        flow.closeReadWithError(nil)
        flow.closeWriteWithError(nil)
        state.release(self)
    }
}
