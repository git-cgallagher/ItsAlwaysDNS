# YogaDNS feature parity

This matrix maps every item in the clean-room spec (`docs/clean-room/yogadns-functional-spec.md`) to ItsAlwaysDNS.

**Status:**
- ✅ done
- ➕ goes beyond YogaDNS
- 🟡 partial
- ❌ not implemented
- — won't do (out of scope, or doesn't apply on our platforms)

## Interception and system integration
| ID | Feature | Status | ItsAlwaysDNS |
|---|---|---|---|
| IC-01 | Transparent system-level capture | ✅ | macOS: pf redirects all port-53 traffic, layered with supplemental resolvers (`mode = "auto"`). Windows: NRPT rules or adapter takeover. Linux: systemd-resolved routing domains. VPN DNS settings are never edited (except opt-in `override`). |
| IC-02 | Original-destination awareness (Bypass) | ✅ | macOS pf mode recovers each query's original server with DIOCNATLOOK, so bypassed queries go exactly where they were headed. Other modes bypass to the system resolvers. |
| IC-03 | Process attribution | ❌ | Not available: on macOS, Windows and Linux these queries come from the system resolver process (mDNSResponder, the DNS Client service, systemd-resolved). The log records the client address and the original server. |
| IC-04 | Duplicate queries handled independently | ✅ | Each query is routed on its own. |
| IC-05 | Track DNS and interface changes | ✅ | Network state refreshes every 15 s. A watchdog re-applies interception every 5 s and the cache is flushed on network changes. |
| IC-06 | IPv4 and IPv6 | ✅ | Listeners, pf rules and upstreams all support both. |
| IC-07 | TCP port 53 | ✅ | TCP is captured and served the same as UDP. Truncated answers retry over TCP. |
| IC-08 | Flush the OS DNS cache | ✅ | `interception.flush_os_cache` (on by default) flushes when rules or the network change. Also `itsalwaysdns flush`. |
| IC-09 | Captive-portal detection | ❌ | Use Pause (tray or `itsalwaysdns pause 15`) while logging in. |
| IC-10 | Intercept third-party injected packets | — | Windows-driver specific. |
| IC-11 | DNS suffix awareness | ✅ | `[rule.when] dns_suffix`. |
| IC-12 | Clean install and uninstall | ✅ | `install` / `uninstall`. `panic` removes every redirection and keeps the daemon paused until `resume` or `install`. A guardian process removes pf rules if the daemon dies. |

## Upstream servers
| ID | Feature | Status | ItsAlwaysDNS |
|---|---|---|---|
| SV-01 | Plain DNS (UDP) | ✅ | `address = "10.0.10.53"` / `"10.0.10.53:5353"` / `"[fd00::1]"` |
| SV-02 | Plain DNS over TCP | ✅ | `tcp://10.0.10.53` |
| SV-03 | DNSCrypt v2 | ✅ | Both ciphers (XSalsa20 and XChaCha20), certificate verification, TCP fallback, `force_tcp`. Tested live against Quad9. Padding always follows the spec (no "disable padding" switch). |
| SV-04 | DNS-over-HTTPS (HTTP/2) | ✅ | `https://…`, bootstrap IPs, platform trust store, connection reuse, certificate pins (`pins`, or the hashes in a stamp). |
| SV-05 | DoH over HTTP/3 | ❌ | |
| SV-06 | DNS-over-TLS | ✅ | `tls://host[:853]`, SNI override, `tls_insecure` for lab CAs, certificate pins. |
| SV-07 | DNS-over-QUIC | ✅ | `quic://host[:853]` and DoQ stamps (RFC 9250), connection reuse, pins. |
| SV-08 | Anonymized DNSCrypt relays | ✅ | `relays = [...]` (`ip:port` or relay stamps) on a DNSCrypt server. A relay is picked at random per query, and certificates are fetched through it too. |
| SV-09/10 | NextDNS / Control D presets | — | Usable as ordinary DoH/DoT servers. |
| SV-11 | `sdns://` stamps | ✅ | Any stamp works as an `address`. `itsalwaysdns stamp <sdns://…>` decodes one. |
| SV-12 | Hostname bootstrap | ✅ | `bootstrap = ["1.1.1.1"]`, IPs embedded in stamps, otherwise the system resolver. |
| SV-13 | ODoH | — | |

## Per-server options
| ID | Feature | Status | ItsAlwaysDNS |
|---|---|---|---|
| SO-01..03 | Name, protocol, address | ✅ | `[[server]] name / address` |
| SO-04 | "DNSSEC supported" | 🟡 | Per rule: `reject_unsigned = true` requires the upstream's AD bit. |
| SO-05 | Check with RTT | ✅ ➕ | Background probes plus "Check now" (tray, dashboard, CLI). Reports reachable and resolving separately, latency, history and a detail message. |
| SO-06 | Interface binding | ✅ ➕ | Per rule (`interface = "en0"`, YogaDNS's "Process via") and per server. |
| SO-07 | Proxy | — | |
| SO-08 | Timeouts | ✅ ➕ | `defaults.timeout_ms`, per-server `timeout_ms`. |
| SO-09 | Server list | ✅ | Dashboard Servers view, tray submenus, `itsalwaysdns servers`. |

## Pools
| ID | Feature | Status | ItsAlwaysDNS |
|---|---|---|---|
| PL-01 | Server pools | ✅ | `[[pool]]` |
| PL-02 | Random selection | ✅ | `strategy = "random"` |
| PL-03 | Best server with background testing | ✅ ➕ | Strategies `failover` (the default), `round-robin`, `fastest` and `race`. Health-aware, with in-query retry on the next member. |
| PL-04 | Anonymized-DNS pool | ✅ | Per-server `relays` (random relay per query). Pools of such servers add random or failover server choice. |
| PL-05 | Pool check | ✅ | Dashboard Pools section. |

## Rules
| ID | Feature | Status | ItsAlwaysDNS |
|---|---|---|---|
| RU-01 | Ordered list, first match wins | ✅ | |
| RU-02 | Rule fields | ✅ | `name`, `enabled`, `domains`, `action`, `target`, `interface`, `when`, `types`, `answers`, `block_mode`, `ttl`, `cache`, `reject_unsigned` |
| RU-03 | Hostname masks | ✅ ➕ | `*.x` (also covers the apex), `x`, `=exact`, `;`-separated lists, globs, `/regex/`, `*`. |
| RU-04 | Hostnames from file | ✅ | `domain_files` (hosts-file format accepted). Files are read in place and re-read on reload. |
| RU-05 | `??SimpleHostnames??` | ✅ | Also spelled `single-label`. |
| RU-06 | Process / Process via / Bypass / Block | ✅ ➕ | `forward` (alias `process`), `system` (alias `bypass`), `block` (`nxdomain`, `refused`, `zero`, `nodata`, `drop`), plus `answer` (static records). |
| RU-07 | Target: server, pool, Default, None | ✅ | Server or pool name, `default` (the interface's own DNS), `system`. |
| RU-08 | Effective-behavior hints | ✅ | `effective` text in the dashboard Rules view and the API. |
| RU-09 | Rule list with in-place edit | 🟡 | Dashboard Rules view (read-only, with active/inactive state) plus the Config editor (validate, save, apply). |
| RU-10 | Skip rule when its interface is down | ✅ | `defaults.skip_rules_when_interface_down`. Setting it to false fails closed. |
| RU-11 | Network-presence triggers | ✅ | `[rule.when] interface = "utun*"`, `dns_suffix`, `ssid`. |
| RU-12 | Clone rule | 🟡 | Copy and paste in the config editor. |
| RU-14 | Query-type matching | ➕ | `types = ["A", "AAAA"]` |

## Default rule, DNSSEC, cache, log
| ID | Feature | Status | ItsAlwaysDNS |
|---|---|---|---|
| DR-01/02 | Persistent Default rule; safe default | ✅ | `defaults.fallback`, which defaults to `system` (bypass). |
| DS-01 | Reject unsigned | ✅ | `reject_unsigned` (trusts the upstream's AD bit). |
| DS-02 | Local DNSSEC validation | ❌ | |
| CA-01 | Response cache | ➕ | TTL-aware, negative caching, route-keyed, flushable. |
| CA-03 | TTL override | ✅ | `defaults.ttl_min` / `ttl_max` |
| LG-01 | Live log | ✅ | Dashboard log (filters, CSV export), `itsalwaysdns log -f`. |
| LG-02 | File log | ✅ | `log.query_log_file` (JSON lines, rotated). Daemon log in `/Library/Logs/ItsAlwaysDNS`. |
| LG-03 | Verbosity | ✅ | `log.level`, `ITSALWAYSDNS_LOG` |
| LG-04 | Per-query fields | ✅ | Name, type, original server, rule, action, upstream, interface, rcode, answers, latency, cached, error. |
| LG-05..07 | Counters, filter/export, rotation | ✅ | |
| BL-01/02 | Block via rules; response type | ✅ | |
| BL-03 | List refresh | 🟡 | Files are re-read on reload. No URL subscriptions. |
| HO-01 | Custom answers | ➕ | `action = "answer"` |
| NA-01..04 | Adapter DNS ("Default") and binding | ✅ | `target = "default"`, `interface = "…"`. The Network view lists interfaces. |

## App, configuration, service
| ID | Feature | Status | ItsAlwaysDNS |
|---|---|---|---|
| ST-01 | Autostart | ✅ | LaunchDaemon + LaunchAgent (macOS), service + Run key (Windows), systemd + XDG autostart (Linux). |
| ST-02 | Close to tray | — | ItsAlwaysDNS is a menu bar app plus a browser dashboard. |
| ST-04/05 | Advanced settings, interface-down handling | ✅ | |
| ST-06 / IM-* | Import servers from resolver lists | 🟡 | `itsalwaysdns import-servers list.md` prints `[[server]]` entries. No check-all import UI. |
| GU-01 | Tray / menu bar | ✅ ➕ | One submenu per server showing reachable / resolves / latency / last check / probe answer / Check now. The icon color shows overall state. Includes pause, flush, reload, and repair when the daemon is down. |
| GU-02/03 | Main window, configuration menu | ✅ | Browser dashboard (Overview, Servers, Rules, Log, Config, Network, Browsers, Doctor). |
| GU-04 | First-run wizard | ❌ | A commented starter config is written on install. |
| GU-05 | Pause | ➕ | 15 min, 1 h, or until resumed. |
| GU-06 | Notifications | 🟡 | macOS and Linux desktop notifications when a server goes down or recovers, interception fails, or the daemon stops. On Windows, the icon color and tooltip show it. |
| GU-07 | Status indication | ✅ | |
| CF-01 | Human-readable config, import/export | ✅ ➕ | TOML. Dashboard download/import, `config show`, and `import-yogadns` converts YogaDNS profiles. |
| CF-02 | `/SilentLoad` | ✅ | `sudo itsalwaysdns config load <file>` validates and hot-loads the file into the running daemon. |
| CF-04 | Imported hosts files | ✅ | |
| SM-01/02 | Service mode and manager | ✅ | `install`, `uninstall`, `status`, `doctor` |

## Beyond YogaDNS (requested for this project)
- **Browser Secure DNS control:** `itsalwaysdns browser status|disable|restore`, `[browsers] secure_dns = "disable"`, and the dashboard Browsers view (Chrome, Edge, Brave, Chromium, Firefox). See `docs/browser-secure-dns.md`.
- **macOS Local Network guidance:** `docs/macos-local-network.md`.
- **End-to-end self-test:** a canary name resolved through the OS resolver every 30 s proves interception works. Its result appears in the tray, dashboard and `status`.
- **`doctor`:** classifies the Mac (GlobalProtect mode, resolver scoping, pf health) and runs a live packet capture showing which process and interface carry a lab lookup.
- **DDR blocking:** encrypted-DNS discovery is answered with NODATA so the OS can't silently upgrade past the routing.

## Matching YogaDNS's observed behavior
From the black-box tests in `docs/clean-room/yogadns-behavior-observations.md`:

| Observed YogaDNS behavior | ItsAlwaysDNS |
|---|---|
| A bare mask (`example.com`) matches **only that exact name** | **Different on purpose:** a bare name covers the domain and its subdomains, like `/etc/resolver`. Use `=example.com` for exact. `import-yogadns` converts bare masks to `=name`, so imported rules behave identically. |
| Masks are anchored, case-insensitive globs: `*` spans dots, `?` matches one character. A mask that starts with `*` also matches the apex (`*.*.mw.x` matches `a.mw.x`, `**.ds.x` matches `ds.x`). | ✅ Same, and covered by tests with the observed matrix. |
| Masks with a leading or trailing dot never match | Leading-dot masks are treated as suffixes. The importer drops them, with a note. |
| Block "Resolve as 0.0.0.0" is the per-rule default: A → 0.0.0.0, AAAA → ::. Unchecked means a silent drop. | ✅ The default `block_mode` is `zero`; `drop` is available. Other query types get NODATA rather than YogaDNS's mismatched `AAAA ::` record. |
| A rule bound to a down adapter: skipped when "ignore" is set, otherwise **fails closed with a null IP** | ✅ Same: `skip_rules_when_interface_down`, otherwise a null answer and no upstream contact. |
| Pools: "redundancy" (sticky lowest-RTT member, background checks, no in-query failover) and "load balancing" (random per query, no failover) | `fastest` (alias `redundancy`) and `random` (alias `balancing`). Both also retry the next healthy member within the query. |
| A single server failing: no reply, so the client times out | SERVFAIL after the timeout. |
| DNS over TCP: rules never apply; `blockTcpPort53` refuses it or lets it leak | Rules apply to TCP exactly as to UDP, so no blocking is needed. |
| TTL override clamps processed answers only | ✅ Same: bypassed and blocked answers are untouched. |
| "Clear DNS cache on configuration change" | ✅ `interception.flush_os_cache` |
| Processed answers appear to come from the original destination, with the client's ID | ✅ The same in pf mode (rdr reverse translation). |
| DoH over HTTP/3 is a separate server type | ❌ Not implemented (DoH over HTTP/2 and DoQ are). |
| Profile `Configuration.xml` | ✅ `itsalwaysdns import-yogadns [Configuration.xml]`, or `POST /api/import/yogadns`, converts servers, pools, rules, the Default rule and settings, and prints notes for anything to review. |
