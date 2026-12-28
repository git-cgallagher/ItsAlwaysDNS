# ItsAlwaysDNS

Per-domain DNS routing for developers on full-tunnel VPNs. Send `*.lab.example` to 10.0.10.53 and `*.staging.example` to 10.0.20.53, and leave everything else with the VPN's DNS. A menu bar icon shows whether each DNS server is reachable and resolving.

ItsAlwaysDNS is a clean-room, cross-platform reimplementation of YogaDNS's feature set. macOS is the primary target, including Macs where GlobalProtect ignores `/etc/resolver`. It also runs on Windows and Linux.

## How it works
```
 app ──► OS resolver (mDNSResponder) ──► port 53 to whatever server it picked (VPN DNS, Wi-Fi DNS …)
                                              │
                         pf (macOS) / NRPT (Windows) / resolved (Linux) steer it to
                                              ▼
                          itsalwaysdns daemon (127.0.0.1:53535)
                          rules, first match wins:
                            *.lab.example     → 10.0.10.53     (lab DNS)
                            *.staging.example → 10.0.20.53     (staging DNS)
                            everything else   → the server the OS originally chose (bypass)
```
- **macOS (`mode = "auto"`)** uses two layers:
  - **pf** redirects every outbound port-53 packet to the daemon, wherever the OS or VPN sent it. That's the YogaDNS-style capture, and it works even when GlobalProtect scopes lookups to its own resolver. The daemon recovers each packet's original destination, so anything not matching a rule continues exactly as before.
  - **Supplemental resolvers** in the system DNS configuration send routed domains to the daemon directly when nothing interferes.

  If the daemon dies, a guardian process removes the pf rules, so DNS never stays broken.
- **Windows:** Name Resolution Policy Table rules for the routed domains (`mode = "nrpt"`), or point every adapter at the daemon (`mode = "adapter"`).
- **Linux:** systemd-resolved routing domains.

## Install (macOS)
Build on the Mac (the script installs the Xcode command-line tools and Rust if they are missing):
```bash
bash scripts/build-macos.sh          # builds both binaries into dist/ (installs Rust if missing)
sudo dist/ItsAlwaysDNS/itsalwaysdns install
```
`install` copies the binaries into `/Library/Application Support/ItsAlwaysDNS/bin`, writes a starter config if there isn't one, starts the LaunchDaemon, and starts the menu bar app now and at every login. Then:
```bash
sudo itsalwaysdns status          # layers, self-test, servers
open http://127.0.0.1:5380/       # dashboard
```
Edit the rules in the dashboard (Config tab) or in `/Library/Application Support/ItsAlwaysDNS/config.toml`. Changes apply automatically. The dashboard asks for an admin token before it changes anything; `sudo itsalwaysdns admin-token` prints it.

For GlobalProtect specifics, troubleshooting and the interception modes, see [docs/macos.md](docs/macos.md).

## Configure
```toml
[[server]]
name = "lab"
address = "10.0.10.53"            # also tcp://, tls://host, https://host/dns-query, sdns:// stamps

[[server]]
name = "staging"
address = "10.0.20.53"

[[rule]]
name = "Lab"
domains = ["*.lab.example"]     # covers lab.example too; =exact, globs, /regex/, ??SimpleHostnames??
target = "lab"

[[rule]]
name = "Staging"
domains = ["staging.example"]
target = "staging"
# interface = "en0"             # send these queries out a specific interface ("Process via")
# [rule.when]                   # only while a network is present
# interface = "utun*"
```
Everything else follows `[defaults] fallback = "system"`, which bypasses to the VPN's or OS's DNS. [config.example.toml](config.example.toml) documents every option: pools (failover, round-robin, fastest, race), block rules, static answers, TTL clamps, the cache, the query log file, and browser policies.

## Everyday commands
| Command | What it does |
|---|---|
| `itsalwaysdns status` | Mode, layers, self-test, counters, server health |
| `itsalwaysdns servers` / `check [name]` | Server health, or run a check now |
| `itsalwaysdns query db.lab.example` | Resolve through the rules and show which rule and server answered |
| `itsalwaysdns log -f` | Live query log |
| `itsalwaysdns pause 15` / `resume` | Temporarily send everything to the system DNS |
| `itsalwaysdns flush` / `reload` | Flush caches, re-read the config |
| `sudo itsalwaysdns admin-token` | Print the token the dashboard needs to change settings |
| `sudo itsalwaysdns config load team.toml` | Validate a config and hot-load it (like YogaDNS's /SilentLoad) |
| `itsalwaysdns import-yogadns` | Convert a YogaDNS profile (Configuration.xml) into an ItsAlwaysDNS config |
| `sudo itsalwaysdns doctor` | Diagnose interception and VPN interaction |
| `sudo itsalwaysdns browser disable` | Turn off browser Secure DNS, which otherwise bypasses ItsAlwaysDNS |
| `sudo itsalwaysdns panic` | Emergency: remove every redirection; the daemon stays paused until `itsalwaysdns resume` |
| `sudo itsalwaysdns uninstall` | Remove the service (keeps the config) |

The menu bar app has the same controls. It has one submenu per DNS server (status, reachable, resolves, latency, last check, Check now), plus pause/resume, flush, reload, and links to the dashboard views.

## Browsers
Chrome, Edge, Brave and Firefox can use their own DNS-over-HTTPS and bypass every OS-level DNS router, ItsAlwaysDNS included. Run `sudo itsalwaysdns browser disable` or set `[browsers] secure_dns = "disable"`. See [docs/browser-secure-dns.md](docs/browser-secure-dns.md). For reaching LAN-only hosts from Chrome on macOS, see [docs/macos-local-network.md](docs/macos-local-network.md).

## Build and test
```bash
cargo build --release                       # itsalwaysdns + itsalwaysdns-tray
cargo build --release --no-default-features --features tls   # headless (no tray), e.g. Linux servers
cargo test
```
Windows builds use the GNU toolchain (see `docs/development.md`). The macOS and Linux code paths can be type-checked from any host:
`cargo check --no-default-features --target aarch64-apple-darwin`.

GitHub Actions runs the tests on Linux, macOS and Windows for every pull request.

## Documentation
- [docs/macos.md](docs/macos.md): macOS and GlobalProtect guide, modes, troubleshooting
- [docs/api.md](docs/api.md): control API used by the dashboard, tray and CLI
- [contrib/split-resolver/](contrib/split-resolver/README.md): per-domain DNS through `/etc/resolver`, without the service
- [docs/parity.md](docs/parity.md): YogaDNS feature-parity matrix
- [docs/clean-room/](docs/clean-room/): functional spec the implementation was built from
- [docs/research/](docs/research/): GlobalProtect and macOS DNS research; browser policies and Local Network privacy

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md) to report a bug or propose a change, and the [code of conduct](CODE_OF_CONDUCT.md). Report security problems privately, as described in [SECURITY.md](SECURITY.md).

## Credits
Created and maintained by Chris Gallagher, [Appalachian Cloud Engineering (ACE)](https://appalachiancloud.co).

## License
[MIT](LICENSE). The open-source libraries it links keep their own licenses. ItsAlwaysDNS was written from public documentation and observed behavior, and contains no code, text or assets from another DNS client.
