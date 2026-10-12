import Foundation
import Network
import NetworkExtension
import os

let proxyLog = Logger(subsystem: "com.itsalwaysdns.dnsproxy", category: "provider")

/// Provider settings. They come from the DNS proxy configuration's `providerConfiguration`, which is
/// set by the host app (`enable`) or by an MDM DNSProxy payload's `ProviderConfiguration`.
/// Every key is optional.
struct RelaySettings {
    /// Where the ItsAlwaysDNS daemon listens for flows (`[listen] proxy` in its config).
    var daemonHost = "127.0.0.1"
    var daemonPort: UInt16 = 53536
    /// Prefix each flow with the ItsAlwaysDNS header, which names the server the app was asking.
    /// Set false to send plain DNS (e.g. to port 53535 of a daemon without `[listen] proxy`). Then
    /// unrouted names go to the daemon's system servers instead of the original server.
    var framed = true
    /// Code-signing identifiers whose flows go straight to their server, never to the daemon:
    /// the daemon's own upstream queries. `codesign -s -` names a binary after its file.
    var bypassSigningIdentifiers: Set<String> = ["itsalwaysdns", "com.itsalwaysdns.daemon"]
    /// Source ports for flows sent straight to their server. Use the daemon's `pf_source_ports`:
    /// pf (when loaded) exempts that range, so these queries aren't redirected back to the daemon.
    var sourcePorts: ClosedRange<UInt16> = 30000...30999
    /// After the daemon fails, send new flows straight to their servers for this long.
    var daemonRetrySeconds: TimeInterval = 5

    init() {}

    init(_ dict: [String: Any]?) {
        guard let dict else { return }
        if let v = dict["daemonHost"] as? String { daemonHost = v }
        if let v = dict["daemonPort"] as? Int, let p = UInt16(exactly: v), p != 0 { daemonPort = p }
        if let v = dict["framed"] as? Bool { framed = v }
        if let v = dict["bypassSigningIdentifiers"] as? [String] { bypassSigningIdentifiers = Set(v) }
        if let v = dict["sourcePorts"] as? String {
            let parts = v.split(separator: "-").compactMap { UInt16($0.trimmingCharacters(in: .whitespaces)) }
            if parts.count == 2, parts[0] > 0, parts[0] <= parts[1] { sourcePorts = parts[0]...parts[1] }
        }
        if let v = dict["daemonRetrySeconds"] as? Double, v >= 0 { daemonRetrySeconds = v }
    }

    var summary: String {
        "daemon \(daemonHost):\(daemonPort) \(framed ? "framed" : "plain"), "
            + "bypass \(bypassSigningIdentifiers.sorted().joined(separator: ",")), "
            + "source ports \(sourcePorts.lowerBound)-\(sourcePorts.upperBound)"
    }
}

/// State shared by all relays: settings, whether the daemon is reachable, and the live relays.
final class RelayState {
    let queue = DispatchQueue(label: "com.itsalwaysdns.dnsproxy.state")
    private let lock = NSLock()
    private var _settings = RelaySettings()
    private var reachable = true
    private var retryAfter = Date.distantPast
    private var relays: [ObjectIdentifier: AnyObject] = [:]
    private var timer: DispatchSourceTimer?

    private func sync<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    var settings: RelaySettings {
        get { sync { _settings } }
        set { sync { _settings = newValue } }
    }

    /// False while the last probe failed, or shortly after a relay saw the daemon fail.
    var daemonAvailable: Bool { sync { reachable && Date() >= retryAfter } }

    func daemonFailed() {
        sync { retryAfter = Date().addingTimeInterval(_settings.daemonRetrySeconds) }
    }

    /// Relays keep themselves alive through their callbacks; this also keeps them countable.
    func retain(_ relay: AnyObject) { sync { relays[ObjectIdentifier(relay)] = relay } }
    func release(_ relay: AnyObject) { sync { _ = relays.removeValue(forKey: ObjectIdentifier(relay)) } }
    var activeRelays: Int { sync { relays.count } }

    /// Probes the daemon's TCP port every few seconds. A refused connect is immediate on loopback,
    /// so new flows stop going to a daemon that isn't running (fail open).
    func startMonitoring() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now(), repeating: 5)
        t.setEventHandler { [weak self] in self?.probe() }
        t.resume()
        timer = t
    }

    func stopMonitoring() {
        timer?.cancel()
        timer = nil
    }

    private func probe() {
        let s = settings
        guard let port = Network.NWEndpoint.Port(rawValue: s.daemonPort) else { return }
        let conn = NWConnection(host: Network.NWEndpoint.Host(s.daemonHost), port: port, using: .tcp)
        var done = false
        let finish: (Bool) -> Void = { [weak self] up in
            guard !done else { return }
            done = true
            conn.stateUpdateHandler = nil
            conn.cancel()
            guard let self else { return }
            let changed = self.sync { () -> Bool in
                defer { self.reachable = up }
                return self.reachable != up
            }
            if changed {
                if up {
                    proxyLog.notice("daemon reachable at \(s.daemonHost, privacy: .public):\(s.daemonPort)")
                } else {
                    proxyLog.error("daemon unreachable at \(s.daemonHost, privacy: .public):\(s.daemonPort); new flows go straight to their servers")
                }
            }
        }
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready: finish(true)
            case .failed, .waiting: finish(false)
            default: break
            }
        }
        conn.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 2) { finish(false) }
    }
}

/// Wire format shared with the daemon (`src/proxyproto.rs`):
/// magic "IA", version 1, family (0/4/6), port (2), pid (4), address (0/4/16), big-endian.
enum ProxyHeader {
    static let fixedLength = 10

    static func encode(host: String, port: String, pid: pid_t) -> Data {
        // Scoped IPv6 literals ("fe80::1%en0") lose the scope; the daemon can't use it anyway.
        let bare = String(host.split(separator: "%", maxSplits: 1).first ?? Substring(host))
        var family: UInt8 = 0
        var address = Data()
        var portNumber = UInt16(port) ?? 0
        if let v4 = IPv4Address(bare) {
            family = 4
            address = v4.rawValue
        } else if let v6 = IPv6Address(bare) {
            family = 6
            address = v6.rawValue
        } else {
            portNumber = 0
        }
        let p = UInt32(bitPattern: pid)
        var out = Data([0x49, 0x41, 1, family, UInt8(portNumber >> 8), UInt8(portNumber & 0xff)])
        out.append(contentsOf: [UInt8(p >> 24), UInt8((p >> 16) & 0xff), UInt8((p >> 8) & 0xff), UInt8(p & 0xff)])
        out.append(address)
        return out
    }

    /// Length of the header at the start of `data`, or nil if `data` doesn't start with one.
    static func length(of data: Data) -> Int? {
        let b = [UInt8](data.prefix(fixedLength))
        guard b.count == fixedLength, b[0] == 0x49, b[1] == 0x41, b[2] == 1 else { return nil }
        let n: Int
        switch b[3] {
        case 0: n = fixedLength
        case 4: n = fixedLength + 4
        case 6: n = fixedLength + 16
        default: return nil
        }
        return data.count >= n ? n : nil
    }
}

/// Opens a connection to a DNS server from a source port in `range`, retrying other ports while
/// the chosen one is in use, then once from an ordinary ephemeral port. Calls `completion` on
/// `queue` with a ready connection (whose state handler the caller then replaces), or nil.
func connectFromReservedPort(
    host: String, port: Network.NWEndpoint.Port, tcp: Bool, range: ClosedRange<UInt16>?,
    queue: DispatchQueue, attempts: Int = 16, completion: @escaping (NWConnection?) -> Void
) {
    let params: NWParameters = tcp ? .tcp : .udp
    if let range, attempts > 0, let local = Network.NWEndpoint.Port(rawValue: UInt16.random(in: range)) {
        let any: Network.NWEndpoint.Host = host.contains(":") ? .ipv6(.any) : .ipv4(.any)
        params.requiredLocalEndpoint = .hostPort(host: any, port: local)
    }
    let conn = NWConnection(host: Network.NWEndpoint.Host(host), port: port, using: params)
    var settled = false
    conn.stateUpdateHandler = { state in
        guard !settled else { return }
        switch state {
        case .ready:
            settled = true
            completion(conn)
        case .failed(let error), .waiting(let error):
            settled = true
            conn.stateUpdateHandler = nil
            conn.cancel()
            if case .posix(.EADDRINUSE) = error, range != nil, attempts > 0 {
                connectFromReservedPort(host: host, port: port, tcp: tcp, range: range, queue: queue,
                                        attempts: attempts - 1, completion: completion)
            } else {
                proxyLog.error("cannot reach \(host, privacy: .public):\(port.rawValue): \(String(describing: error), privacy: .public)")
                completion(nil)
            }
        default:
            break
        }
    }
    conn.start(queue: queue)
}
