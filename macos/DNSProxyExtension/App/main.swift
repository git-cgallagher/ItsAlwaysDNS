import Foundation

// With a verb, run headless (for scripts and testing), e.g.
//   "/Applications/ItsAlwaysDNS Proxy.app/Contents/MacOS/ItsAlwaysDNSProxy" install
// Without one, show the window.
let usage = """
    usage: ItsAlwaysDNSProxy <verb> [--port N] [--plain] [--bypass ID,ID]
      install     activate the system extension, then enable the DNS proxy
      activate    activate (or update) the system extension
      enable      install and enable the DNS proxy configuration
      disable     disable the DNS proxy configuration
      remove      remove the DNS proxy configuration
      deactivate  remove the system extension
      status      show the extension and configuration state
    --port N        daemon port (default 53536, the daemon's [listen] proxy)
    --plain         send plain DNS without the header (for a daemon without [listen] proxy,
                    with --port 53535); unrouted names then go to the daemon's system servers
    --bypass IDs    code-signing identifiers sent straight to their server instead of the
                    daemon (default itsalwaysdns,com.itsalwaysdns.daemon: the daemon itself)
    """

let args = Array(CommandLine.arguments.dropFirst())
let verbs: Set = ["install", "activate", "enable", "disable", "remove", "deactivate", "status", "help", "--help"]

if let verb = args.first, verbs.contains(verb) {
    if verb == "help" || verb == "--help" {
        print(usage)
        exit(0)
    }
    func option(_ name: String) -> String? {
        guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
        return args[i + 1]
    }
    let configuration = ExtensionController.providerConfiguration(
        port: option("--port").flatMap { Int($0) } ?? 53536,
        framed: !args.contains("--plain"),
        bypass: option("--bypass").map { $0.split(separator: ",").map(String.init) }
            ?? ExtensionController.defaultBypass)

    let controller = ExtensionController { print($0) }
    func finish(_ error: Error?) {
        if let error {
            FileHandle.standardError.write("error: \(error.localizedDescription)\n".data(using: .utf8)!)
            exit(1)
        }
        exit(0)
    }
    switch verb {
    case "install":
        controller.activate { e in
            if e == nil { controller.enableProxy(configuration: configuration, finish) } else { finish(e) }
        }
    case "activate": controller.activate(finish)
    case "enable": controller.enableProxy(configuration: configuration, finish)
    case "disable": controller.disableProxy(finish)
    case "remove": controller.removeProxy(finish)
    case "deactivate": controller.deactivate(finish)
    default:
        controller.extensionStatus { e in
            if e == nil { controller.proxyStatus(finish) } else { finish(e) }
        }
    }
    dispatchMain()
} else {
    HostApp.main()
}
