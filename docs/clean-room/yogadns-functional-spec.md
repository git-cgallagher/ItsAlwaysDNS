# YogaDNS: Functional Specification (Clean-Room Input for ItsAlwaysDNS)

- **Prepared by:** spec team, 2026-10-12
- **Subject:** YogaDNS for Windows, version 1.51 (2026-09-30) as installed. Some public documentation and screenshots show older builds (1.0x to 1.2x), and this is noted where it matters.
- **Audience:** the ItsAlwaysDNS implementation team. This document is your only input. Do not consult YogaDNS binaries.

---

## 0. How to read this document

### 0.1 Clean-room provenance

**Sources used:**
- The public yogadns.com pages: home, docs, the use-case articles, download/changelog, pricing, screenshots, and privacy policy.
- The screenshot images published on yogadns.com.
- dnscrypt-proxy and DNSCrypt public documentation.
- Public third-party forum posts.
- The *layout* of the install directory.
- Three plain-text files shipped with the product: `dnscrypt-proxy.toml`, `public-resolvers.md`, and `root.key`.
- The user's saved profile, `%APPDATA%\YogaDNS\Configuration.xml`. Only field names and structure were taken from it. No values were copied.

**Sources not used:**
- No `.exe`, `.dll`, `.sys`, `.cat`, or `unins*` file was opened, run, disassembled, or string-scanned.
- `Driver\DnsFltEngineDrv.inf` is plain text, but it is not on the explicit allowlist, so it was **not** opened. Only its name is recorded.
- The Windows registry was not inspected.

All prose here is paraphrased. UI labels, feature names, and field names are reproduced as identifiers.

### 0.2 Evidence tags

| Tag | Meaning |
|---|---|
| **DOC** | yogadns.com/docs/ main page. The anchor is given, e.g. DOC#rules. |
| **UC-IF / UC-LEAK / UC-SEC / UC-NDNS** | Use-case articles: docs/interfaces/, docs/dns-leak/, docs/dnssec/, docs/nextdns/ |
| **CL x.yy** | Changelog entry on yogadns.com/download/ for version x.yy |
| **SS:file** | A screenshot image published on yogadns.com. Paths are listed in §7. |
| **HOME / PR / PRIV** | Home page / pricing pages / privacy policy (yogadns.com/legal/) |
| **CFG** | The user's saved `Configuration.xml`. Only field names and structure are used. |
| **SHIP** | Install directory layout or the shipped plain-text files |
| **DCP** | dnscrypt-proxy / DNSCrypt public docs (dnscrypt.info, GitHub) |
| **FORUM** | Public third-party forum posts |
| **INF** | Spec-team inference. This is **not documented**. Treat it as a reasonable reading or design suggestion, not as fact. |

### 0.3 Priority legend (for the ItsAlwaysDNS use case)

**Use case:** developers on a full-tunnel GlobalProtect VPN need per-domain DNS routing to isolated lab, staging, and prod networks. For example, `*.lab.example` goes to 10.0.10.53 and `*.staging.example` goes to 10.0.20.53. Everything else must keep using the VPN's own DNS. Simplicity matters. The platforms are macOS first, then Windows and Linux.

- **MUST**: required for the use case or for basic correctness.
- **SHOULD**: strongly helps the use case, robustness, or UX.
- **COULD**: parity nice-to-have, with low value for the use case.
- **WON'T**: out of scope for an internal tool, or vendor/OS-specific.

---

## 1. Overview

### 1.1 What the product does

YogaDNS is a Windows DNS client that captures DNS queries at the OS level. It sees both the system resolver's queries and those of applications that send their own DNS packets, and it does so without any change to adapter DNS settings. For each query it walks an ordered list of user-defined **rules**, keyed mainly on the queried hostname. The matching rule picks one of three outcomes:

- **Bypass**: let the query go unchanged to whichever DNS server the OS targeted.
- **Block**: drop the query.
- **Process**: resolve the query itself, through a user-defined **DNS server**, a **pool** of servers, or the DNS servers belonging to a network adapter. The upstream connection can optionally be forced through a specific network adapter (Ethernet, Wi-Fi, VPN). DNSSEC can optionally be validated.

Upstream protocols include plain DNS, DoH (HTTP/2 and HTTP/3), DoT, DoQ, DNSCrypt, and Anonymized DNSCrypt relays, plus built-in NextDNS support. (HOME, DOC#intro)

Publicly stated motivations:
- Control DNS on multi-homed and VPN systems, where the Windows resolver may query every adapter's DNS server in parallel. This leaks internal names to public DNS, or public browsing to corporate DNS (UC-IF, UC-LEAK).
- Add encrypted DNS protocols and local DNSSEC validation, which Windows lacks (UC-SEC).

The website's copyright holder is VentoByte SL.

### 1.2 Architecture (public description plus observed layout)

| Component | What is known | Source |
|---|---|---|
| GUI application (`YogaDNS.exe`) | Main window with a live log, plus a system-tray icon. In normal (non-service) mode, the app's own log shows it starting the driver link and the "engine". This suggests the resolution engine runs inside the user's app process in this mode. | DOC#quick, DOC#main-window, SS:dnssec/test.png (startup log lines), INF |
| Kernel network filter driver | Install subfolder `Driver\` contains `DnsFltEngineDrv.sys/.inf/.cat`. The app logs a driver version at startup. The changelog notes driver updates for Microsoft requirements (1.41), an ARM install fix (1.38), and a fix for a crash caused by non-DNS traffic on UDP port 53 (1.15). Together these imply packet-level inspection of port-53 traffic. | SHIP (layout), CL 1.15/1.38/1.41, SS:dnssec/test.png |
| Encrypted-protocol engine (`dnscrypt.dll`) | dnscrypt-proxy is embedded as a library. The changelog names updates to dnscrypt-proxy 2.0.39 and 2.0.45, and the app log prints the embedded dnscrypt-proxy version at startup. It ships with `dnscrypt-proxy.toml`, where `listen_addresses` is empty: there is no local listener, and queries are fed in-process (INF). | SHIP, CL 1.12/1.19, SS:dnssec/test.png |
| TLS/QUIC stack | CL 1.35 replaced OpenSSL with BoringSSL in the same release that added DoQ. Upstream dnscrypt-proxy supports neither DoT nor DoQ. INF: YogaDNS implements DoT, DoQ, and DoH3 itself, outside dnscrypt-proxy. | CL 1.35, DCP, INF |
| `root.key` | DNSSEC root trust anchors as zone-file DS records. Three entries, covering the current and recent root KSKs. Refreshed by product updates (CL 1.51 cites the October 2026 root KSK rollover). | SHIP, CL 1.51 |
| `public-resolvers.md` | A bundled, old (v2-format, 2019) copy of the DNSCrypt public resolver list. INF: an offline seed for server import. | SHIP |
| `ServiceManager.exe` | Helper GUI to install and control YogaDNS as a Windows Service (Pro edition). | DOC#service |
| Per-user profile | `%APPDATA%\YogaDNS\Configuration.xml` (human-readable XML). Hostname files that rules import are copied into the same folder. | DOC#rules, DOC#log, CFG |
| Machine-wide profile | A `Configuration.xml` in the program folder can carry "global configuration" (CL 1.19). None exists in this install. | CL 1.19, SHIP |
| Logs | The screen log, plus an optional file log in a user-chosen folder. The service log defaults to a `YogaDNS` folder under the Windows TEMP directory. | DOC#log, SS:docs/service.png |
| Network egress | The app contacts only the user's configured DNS servers, plus the vendor site for an optional update check that can be disabled. It does not store or analyze queries. | PRIV |

**Functional per-query pipeline** (DOC and log examples; ordering partly INF):

1. A process sends a DNS query to some DNS server. That is the server the OS or app chose; on multi-homed Windows it may be several servers at once.
2. The query is captured. The engine records the original destination server (IP:port), query type, DNS transaction ID, process image name, and PID. These are logged as `request`.
3. Rules are evaluated top to bottom, and the first enabled, applicable, matching rule wins. If nothing matches, the Default rule applies.
4. The action is executed:
   - **Bypass**: the original packet continues untouched to the original server. Its answer is logged as `reply (direct)`.
   - **Block**: the query is discarded, so the client times out. Since 1.14 a block can instead answer `0.0.0.0` (CL 1.14). How that is chosen is unknown.
   - **Process**: the engine resolves the query through the chosen upstream server, pool, or adapter-default servers, with the connection bound to the chosen adapter or the system default. It applies DNSSEC checks if the rule asks for them, then returns the answer to the client (INF: as if it came from the original server). This is logged as `process` and then `reply`.
5. Every step is written to the log at the configured verbosity.

### 1.3 Platforms and version history (highlights)

Supported OS: Windows 7, 8, 10, 11 and Server 2012, 2016, 2019, 2022 on x86, x64, and ARM (download page). The install needs no reboot (DOC#install).

| Version | Notable functional change |
|---|---|
| 1.0 (2019-02) | First beta |
| 1.01 | Integrates with the system default DNS server; caches intermediate requests; improves interface binding; DNSSEC options move from server to rule |
| 1.02 | Reacts dynamically when the default DNS server changes; IPv6 fixes |
| 1.04 | Autorun; automatic update check |
| 1.05 | Status bar |
| 1.12 | Server check and import from the web; Anonymized DNS relays; rules accept external hosts files; First Start Wizard; DNSCrypt "disable query padding" |
| 1.14 | Built-in NextDNS; Block can answer 0.0.0.0; installer offers autostart |
| 1.15 | Fast processing of large hosts files |
| 1.16 | NextDNS "Ultra-Low Latency Network" option |
| 1.19 | DoT; plain DNS over TCP; redundancy pools that "use the best server automatically"; Windows Service mode; `/SilentLoad` command-line switch; global Configuration.xml |
| 1.21 | Background testing of redundancy-pool servers fixed |
| 1.22 | Release (non-beta); Basic and Pro editions introduced |
| 1.27 | Rules can identify an adapter by name, DNS suffix, or Wi-Fi SSID and use these to trigger activation; TTL override (Configuration → Advanced) |
| 1.31 | Captive-portal detection option; option to intercept DNS packets injected by third-party filters; DoT certificate checks; redundancy-pool testing improved |
| 1.35 | DNS over QUIC; BoringSSL |
| 1.38 | DNSCrypt "Force TCP"; `??SimpleHostnames??` rule keyword; plain DNS security hardening |
| 1.41 | DNS over HTTP/3 |
| 1.43 | Control D in the Configuration Wizard |
| 1.44 | Service settings editable from the main app without a restart |
| 1.47 | Household license; DNS-suffix bug fix |
| 1.51 | DNSSEC crash fix; root trust anchor update |

---

## 2. Feature inventory

### 2.1 Interception and system integration

| ID | Feature | Functional description | Source | Priority |
|---|---|---|---|---|
| IC-01 | Transparent system-level capture | Captures queries from the system resolver and from apps, with no edits to adapter or VPN DNS settings. Users configure nothing per application. | HOME, DOC#intro | **MUST** (macOS mechanism is ours to choose; the behavior requirement is "no per-app config, VPN client's DNS settings left alone") |
| IC-02 | Original-destination awareness | Each captured query carries the IP:port of the server the OS sent it to. **Bypass** relies on this to forward unchanged. | DOC#quick (log `server=`), DOC#rules | **MUST** (bypass semantics) |
| IC-03 | Process attribution | The log shows the originating program name and PID per query. It is used only for display; rules cannot match on it. | UC-IF, UC-LEAK logs | SHOULD (troubleshooting) |
| IC-04 | Parallel/duplicate query handling | When the OS sends the same question to several servers at once, each copy is captured and handled by the rules independently. A rule therefore forces all copies to the same target, which is the leak-prevention mechanism. | UC-IF, UC-LEAK | SHOULD |
| IC-05 | Track default DNS and interface changes | Picks up changes to the system default DNS server and default interface at runtime, such as a VPN connecting or disconnecting. | CL 1.01, 1.02 | **MUST** |
| IC-06 | IPv4 and IPv6 | Captures and resolves over both. IPv6 server addresses are written in brackets. | HOME, SS:screenshots/dns-server-pools.png | SHOULD |
| IC-07 | Block TCP port 53 | Profile flag `blockTcpPort53`. INF: blocks outbound plain-DNS-over-TCP so clients cannot sidestep capture or rules over TCP. The UI label is not documented. | CFG, INF | SHOULD (ItsAlwaysDNS must at least handle DNS over TCP, e.g. truncated-response fallback, so TCP lookups follow the same rules) |
| IC-08 | Flush OS DNS cache | Profile flag `clearDnsCache`. INF: flushes the OS resolver cache when the engine starts or the config changes, so new routing applies to names already cached. | CFG, INF | SHOULD |
| IC-09 | Captive-portal detection | Optional (Configuration → Advanced). Detects networks that require a web login, such as hotspots. INF: relaxes processing so the portal's own DNS works until login. | CL 1.31, CFG `captivePortalDetection` | COULD |
| IC-10 | Intercept third-party-injected packets | Compatibility option (Configuration → Advanced). It also captures DNS packets injected by other network filter drivers. | CL 1.31, CFG `interceptOthers` | WON'T (Windows-specific) |
| IC-11 | DNS suffix awareness | Windows appends connection-specific DNS suffixes to short names. YogaDNS fixed a suffix-related problem (1.47) and lets rules key on an adapter's DNS suffix (1.27). | CL 1.27, 1.47 | COULD |
| IC-12 | Clean install/uninstall | No reboot. The uninstaller removes everything. | DOC#install | SHOULD |

### 2.2 Upstream server types and protocols

| ID | Protocol | Fields and behavior | Source | Priority |
|---|---|---|---|---|
| SV-01 | **Plain DNS (UDP)** | Address `IP` or `IP:port` (default 53). IPv6 as `[addr]` or `[addr]:port`. Address is mandatory. | DOC#servers | **MUST** |
| SV-02 | **Plain DNS over TCP** | Added in 1.19. Whether it is a separate protocol choice or an option is unknown. | CL 1.19 | SHOULD |
| SV-03 | **DNSCrypt** (v2) | Address `IP[:port]`, Public key (shown as colon-separated hex), and Provider name, all mandatory. Options: **Disable query padding** (for servers that mishandle padding) and **Force TCP** (1.38). | DOC#dnscrypt, SS:docs/dnscrypt-dns.png, CL 1.12/1.38 | COULD |
| SV-04 | **DNS over HTTPS** (HTTP/2) | URL is mandatory. The IP field is optional and serves as a bootstrap address so the URL host need not be resolved (INF). **Hashes** are optional: SHA-256 hashes of a certificate in the chain, used for pinning, per the stamp spec. | DOC#doh, SS:docs/dns-server.png, DCP | COULD |
| SV-05 | **DoH over HTTP/3** ("DoH3") | Added in 1.41. Pricing advertises "DoH(2/3)". Whether it is a protocol choice or a DoH option is unknown. | CL 1.41, PR | COULD |
| SV-06 | **DNS over TLS** | IP address and/or Hostname (SNI and certificate name), plus optional Hashes. Certificate validity is checked and reported (1.31). INF: default port 853. | DOC#dot, SS:docs/dot-dns.png, CL 1.19/1.31 | COULD |
| SV-07 | **DNS over QUIC** | Same fields as DoT. | DOC#doq, CL 1.35 | COULD |
| SV-08 | **Relay** (Anonymized DNSCrypt relay) | Added like a server, with protocol "Relay" and an address. It only has an effect inside a pool that also holds DNSCrypt servers (§2.4). | DOC#pools, SS:screenshots/relays.png | COULD |
| SV-09 | **NextDNS** | Dedicated protocol, carried over DoH. Fields: **Configuration ID** (required; the bare ID, not a URL, per FORUM), **Device name** (optional, with a **Use current** checkbox that fills in this computer's name), and an IP that may be left blank to use a built-in NextDNS anycast address. Supports the "Ultra-Low Latency Network" option (1.16). Rule hints display the configuration ID. | UC-NDNS, SS:docs/nextdns/server-nextdns.png, CL 1.14/1.16, FORUM | WON'T |
| SV-10 | **Control D** | Offered as a preset in the Configuration Wizard. | CL 1.43 | WON'T |
| SV-11 | **sdns:// stamps** | A per-server **sdns://** button opens a "DNS Stamp" dialog. Pasting a stamp fills the server fields (import); the dialog also shows the stamp for the current fields (export). Stamp format: §3.7. | DOC#servers, SS:docs/sdns.png, DCP | COULD |
| SV-12 | Server hostname bootstrap | For DoH, DoT, and DoQ, the hostname needs an IP. Supplying one in the IP field avoids a lookup. Fixes for resolving DNS-server hostnames shipped in 1.31 and 1.35, but the mechanism (system DNS? a fallback resolver?) is undocumented. The embedded engine's `fallback_resolver` is unset and `ignore_system_dns=false`. | CL 1.31/1.35, SHIP | COULD |
| SV-13 | Oblivious DoH (ODoH) | **Not advertised** anywhere by YogaDNS, although dnscrypt-proxy supports it. | (absence), DCP | WON'T |

### 2.3 Per-server options

| ID | Option | Description | Source | Priority |
|---|---|---|---|---|
| SO-01 | User friendly name | Free text. Rules and logs refer to the server by it. | DOC#servers | **MUST** |
| SO-02 | Protocol / Type | Selector; the fields below it change with the protocol. The dialog is titled "Protocol" in older builds and "Type" in newer ones. | DOC#servers, SS:docs/dot-dns.png | **MUST** (at least Plain) |
| SO-03 | IP address and optional port | See SV-01. Mandatory for Plain and DNSCrypt, optional for DoH, DoT, DoQ, and NextDNS. | DOC#servers | **MUST** |
| SO-04 | DNSSEC Supported | Declares that the server handles DNSSEC. Only when this is set can rules using the server enable their DNSSEC options. | DOC#servers | COULD |
| SO-05 | Check | Sends a test query and shows an approximate round-trip time (RTT) beside the button. In the server list, rows are colored green (good) or red (failed) after a check. | DOC#servers, SS:docs/pools.png | SHOULD |
| SO-06 | Interface binding | **Not** a server property. Binding is chosen per **rule**, through the Action field (§2.5). | DOC#rules | (design note) |
| SO-07 | Proxy (SOCKS/HTTP) | Not exposed. The embedded engine's proxy settings stay unset in the shipped TOML. | SHIP, (absence) | WON'T |
| SO-08 | Timeouts / retries | Not user-configurable. The shipped engine config uses a 2500 ms query timeout, 30 s HTTP keepalive, and a 240-minute DNSCrypt certificate refresh. The docs' redundancy-pool example shows a failed upstream lookup taking about 2 s. | SHIP, DOC#pools | SHOULD (a sane internal default; optionally configurable) |
| SO-09 | Server list window | Columns: Name, Protocol, Address or URL (sortable by header click). Buttons: Add, Edit, Remove, Check (works on a multi-selection), Get from the web, Server Pools. | DOC#servers, SS:screenshots/dns-server-list.png | SHOULD |

### 2.4 Pools, relays, and health behavior

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| PL-01 | Server pools | A named group of servers, protocols mixed, built in a "Server Pools" subwindow by dragging servers from the list onto a tree. Pools can be created, renamed, and removed. A pool can be assigned to a rule anywhere a server can. Rows show `<server> [<Protocol>]`. | DOC#pools, SS:docs/pools.png | SHOULD (lab DNS often has a primary and a secondary) |
| PL-02 | Selection strategy: random | The docs and the pool window caption both say each request goes to a randomly chosen member. Per the docs, if the chosen server fails, that query fails (no in-query retry); the client's own retry will probably land on a different member. | DOC#pools, SS:docs/pools.png | (see PL-03) |
| PL-03 | "Redundancy pools", best-server selection | **Conflicts with PL-02.** CL 1.19 describes redundancy pools that automatically use the best server. CL 1.21 fixes their *background testing*, and CL 1.31 improves it. INF: since 1.19, plain pools run periodic background health and latency tests and steer queries to healthy, fast members. The exact algorithm (fastest? weighted? sticky?) and the test interval are unknown. | CL 1.19/1.21/1.31 | **SHOULD**. Implement as an ordered failover or fastest-healthy pool with background health checks and in-query retry on another member. That beats YogaDNS's documented behavior and keeps things simple. |
| PL-04 | Anonymized DNS pool | A pool with at least one Relay and at least one DNSCrypt server. Each query goes to a randomly chosen DNSCrypt server via a randomly chosen relay. If either fails, the query fails. The log names the pool and relay used. | DOC#pools, DOC#anonymized, SS:screenshots/relays.png | COULD |
| PL-05 | Pool and server check | The Check button tests servers and pools. Member rows are colored by status. | DOC#pools, SS:docs/pools.png | COULD |
| PL-06 | Load-balancing knobs | None exposed in YogaDNS. The embedded dnscrypt-proxy has `lb_strategy` (p2, ph, fastest, random), but it is unset in the shipped TOML, and YogaDNS does its own pool selection (INF). | SHIP, DCP | WON'T |

### 2.5 Rules

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| RU-01 | Ordered rule list, first match | Rules are evaluated top to bottom. The first matching rule decides; if none matches, the **Default** rule applies. Rules are reordered with **Up** and **Down**. | DOC#rules, SS:docs/rule-list.png | **MUST** |
| RU-02 | Rule fields | **Enabled** (checkbox), **Name**, **Hostnames**, **Action**, **DNS Server**, and two **DNSSEC** checkboxes. | DOC#rule-edit, SS:docs/rule-ifs.png | **MUST** (DNSSEC: COULD) |
| RU-03 | Hostname patterns | A list of masks separated by `;` or newline. Wildcards such as `*.example.com` are supported, and `*` alone means everything. The dialog's examples are a full name, a `*.`-prefixed domain, and `*.local`. Full semantics: §4. | DOC#rules, SS:docs/rule-ifs.png | **MUST** |
| RU-04 | Hostnames from file | **From File...** picks a file; standard hosts-file format is accepted and IP columns are ignored. The file is **copied** into the profile folder and reloaded from there at every start, so the original is no longer used. The rule then shows a `file://<filename>` entry that can sit alongside ordinary masks. Large files load fast (1.15). | DOC#rules, SS:interfaces/rules1.png, SS:interfaces/block.png, CL 1.12/1.15 | SHOULD |
| RU-05 | `??SimpleHostnames??` keyword | A special token for the hostname list that matches single-label names with no domain part. | CL 1.38 | SHOULD (corporate short names) |
| RU-06 | Actions | **Process**: resolve through the chosen DNS Server, over the system default interface. **Process via \<adapter\>**: one entry per network adapter on the system, with `[down]` appended when the adapter is disconnected; resolves through the chosen DNS Server with the upstream connection made over that adapter. **Bypass**: ignore the query, which proceeds unchanged to its original server. **Block**: discard silently, so the client times out; optionally answer 0.0.0.0 (CL 1.14). | DOC#rules, SS:docs/rule-ifs.png, CL 1.14 | **MUST**: Process, Bypass. SHOULD: Process via adapter, Block |
| RU-07 | DNS Server choices | Any defined server; any pool; **Default**, meaning the DNS servers configured on the adapter named in Action (§2.12); or **None**, shown when Action is Block. | DOC#rules, SS:docs/rule-list.png | **MUST** |
| RU-08 | Contextual hints | Under Action and DNS Server, the dialog shows one or two lines explaining the effective behavior. Examples: "resolve through the selected DNS server and default interface"; for an adapter, its IP; for Default, the adapter's actual DNS server addresses. | DOC#rules, SS:interfaces/corp-rule.png, SS:nextdns/rule.png | SHOULD (good for simplicity) |
| RU-09 | Rule list window | Columns: Rule Name, Hostnames, Action, DNS Server. A checkbox per row enables or disables the rule. Name, Action, and DNS Server can be edited **in place** in the list. Buttons: Add, Clone, Edit, Remove, Up, Down. Footer text explains the ordering and the checkboxes. | DOC#rules, SS:docs/rule-list.png | SHOULD |
| RU-10 | Ignore rule when its interface is down | A **single global checkbox** in the rule list window. It affects only rules bound to an adapter: when checked, a rule whose adapter is down is skipped and evaluation continues with the next rule. Behavior when unchecked is undocumented (§4.4). Profile field: `ignore_rule_if_interface_down`. | DOC#rules, SS:interfaces/ignore.png, CFG | SHOULD (VPN disconnect handling) |
| RU-11 | Network-presence triggers | Since 1.27 a rule can identify its adapter by **name**, **DNS suffix**, or **Wi-Fi SSID**, and can use that to *trigger* the rule, meaning the rule is active only while that network is present. The intro docs say rules can be made to apply only when a given network or VPN connection is available. Rule fields: `interface_id`, `interface_id_type`, `interface_name`. The UI for this is not documented. | CL 1.27, DOC#intro, CFG | SHOULD (bind lab rules to the GlobalProtect adapter by name or suffix rather than a volatile ID) |
| RU-12 | Clone rule | Duplicates a rule for editing. | DOC#rules | COULD |
| RU-13 | Rule-level DNSSEC | See §2.7. | DOC#rule-edit | COULD |
| RU-14 | Not supported | No public evidence of matching on **query type**, **process/application**, **client address**, or **time schedule**. No **custom-answer/rewrite** action beyond Block's 0.0.0.0. The embedded dnscrypt-proxy offers schedules, cloaking, and forwarding rules, but the shipped TOML leaves them disabled and the UI does not expose them. | (absence), SHIP | Process match: COULD. Query-type match: COULD. Others: WON'T |

### 2.6 Default rule behavior

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| DR-01 | Persistent Default rule | It always exists and is always last. It cannot be removed or disabled, and its name and hostnames (`*`) are fixed and shown greyed out. Action, DNS Server, and DNSSEC options are editable. It is stored as an ordinary `Rule` element named `Default` (CFG). | DOC#quick, DOC#rules, SS:nextdns/rule.png, CFG | **MUST** |
| DR-02 | Empty-configuration behavior | With no servers and no rules, the Default rule is **Bypass**: every query passes through untouched but is still logged (`bypass : rule=Default`). The First Start Wizard's "empty configuration" choice leaves queries unaltered. | DOC#quick, SS:docs/wizard.png | **MUST** (safe default) |

### 2.7 DNSSEC

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| DS-01 | Reject unsigned names (per rule) | Refuse a result that lacks a valid DNSSEC signature. Without local validation, this trusts the upstream server's validation (AD bit), so the channel must be secure. The docs advise using it only for domains known to be signed. | DOC#rule-edit, UC-SEC | COULD |
| DS-02 | Request and validate all signatures (per rule) | Full **local** validation: the engine fetches DNSKEY and DS records at every level up to the root and verifies the chain, which is slower. Results for intermediate zones are cached. Outcomes are logged as "DNSSEC check passed", "...failed (answer is not signed)", or "...failed". Failing answers are not delivered (INF: dropped, with the exact client-visible result unknown). | DOC#rule-edit, UC-SEC, CL 1.01 | COULD |
| DS-03 | Root trust anchors | Shipped as DS records in `root.key` and updated through releases. | SHIP, CL 1.51 | COULD |
| DS-04 | Precondition | DNSSEC options only work with servers flagged **DNSSEC Supported**. These options moved from server to rule in 1.01. | DOC#servers, CL 1.01 | COULD |

### 2.8 DNS cache and TTL

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| CA-01 | Response cache | **None documented.** The embedded dnscrypt-proxy cache is off (`cache = false`) in the shipped TOML. INF: YogaDNS relies on the OS resolver cache. | SHIP, (absence) | COULD (a small TTL-respecting cache is harmless; keep it optional) |
| CA-02 | DNSSEC intermediate cache | DNSKEY and DS results for parent zones are cached to speed later validations. | UC-SEC, CL 1.01 | COULD |
| CA-03 | TTL override | Configuration → Advanced lets the user override the TTL in answers. Profile fields `ttlMin` and `ttlMax` (integer seconds). INF: answer TTLs are clamped to [min, max], and the defaults leave TTLs effectively unchanged. | CL 1.27, CFG | COULD (a low max TTL helps when lab IPs change) |
| CA-04 | OS cache flush | See IC-08. | CFG | SHOULD |

### 2.9 Query log

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| LG-01 | Live screen log | A scrolling text log in the main window. **Clear Display** empties it. | DOC#main-window | **MUST** (some live query view; a CLI tail is acceptable) |
| LG-02 | File log | Optional log file. **Log → File → Set Log Folder...** and **Open Log Folder...**. | DOC#log | SHOULD |
| LG-03 | Verbosity | Four levels: **Errors Only**, **Normal**, **Verbose**, **Debug**. Screen and file are set independently from the toolbar or the Log menu, and the file log can also be **Disabled**. The docs advise Verbose or Debug to see per-query process lines and DNSSEC detail. | DOC#log, SS:docs/main.png | SHOULD |
| LG-04 | Per-query fields | Timestamp, hostname, event (request / process / bypass / reply / reply (direct) / DNSSEC ...), query type, transaction ID, original server, program, PID, chosen upstream (name, protocol, pool, relay, address), adapter (name and local IP), rule name, and answer IPs. Grammar: Appendix A. | DOC, UC-* logs | **MUST**: hostname, qtype, rule, upstream, result |
| LG-05 | Processed counter | The status bar shows the running count of resolves processed, plus the version, shown as a link. | SS:docs/main.png | COULD |
| LG-06 | Filtering / search / export | **Not documented.** There is no structured query table, filter box, or export beyond the plain file log. | (absence) | COULD (filtering by rule or name is a cheap UX win) |
| LG-07 | Log rotation | Not documented for the YogaDNS log. The shipped engine TOML rotates dnscrypt-proxy's own logs at 10 MB, 7 days, 1 backup. | SHIP | COULD |

### 2.10 Blocking and filter lists

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| BL-01 | Block via rules | Action **Block** with masks and/or hosts files, e.g. an ad-hosts file, appears in the docs' example rule lists. | DOC#rules, SS:docs/rule-list.png, SS:interfaces/block.png | SHOULD (minimal) |
| BL-02 | Block response type | Silent drop, which causes a client timeout, or a 0.0.0.0 answer (since 1.14). Where it is selected is unknown. | DOC#rules, CL 1.14 | SHOULD (prefer an immediate NXDOMAIN or 0.0.0.0 over timeouts) |
| BL-03 | List updating | No subscription or auto-refresh. Imported files are snapshots copied into the profile folder. A forum user gave up on large threat lists because keeping them updated was a chore. | DOC#rules, FORUM | COULD |
| BL-04 | Engine blocklists | dnscrypt-proxy's name and IP blocklists and allowlists exist in the engine but are left disabled in the shipped TOML and not exposed. | SHIP | WON'T |

### 2.11 Hosts-style overrides (custom answers)

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| HO-01 | Local records / hosts overrides | **Not supported.** Hosts files serve only as name lists for matching, and their IPs are ignored. There is no "answer X with IP Y" feature. dnscrypt-proxy's `cloaking_rules` is present but commented out in the shipped TOML. | DOC#rules, SHIP | COULD (useful for pinning a lab name, but not parity) |

### 2.12 Using the network adapter's own DNS ("Default" server)

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| NA-01 | DNS Server = **Default** | Resolve through the DNS servers **configured on the adapter** chosen in Action. With plain **Process**, that is the system default interface's DNS servers. The rule hint lists the actual addresses. | DOC#rules, SS:interfaces/corp-rule.png | **MUST**. This is how "everything else keeps using the VPN's DNS" can be expressed explicitly; the alternative is Default = Bypass. |
| NA-02 | Adapter binding | With **Process via X**, the upstream socket goes out through adapter X. The log shows `interface=<name> (<local IP>)`. | UC-IF logs, CL 1.01 | SHOULD |
| NA-03 | Adapter enumeration | The Action dropdown lists every adapter (Ethernet, Wi-Fi, VPN, virtual ones) and marks disconnected adapters `[down]`. | SS:docs/rule-ifs.png, SS:interfaces/rules2.png | SHOULD |
| NA-04 | Documented recipes | **Leak prevention:** a rule for `*` with Process via VPN adapter and server Default. **Split routing:** `*.corpdomain` goes via the VPN adapter with server Default, while the Default rule goes via Ethernet with server Default. | UC-LEAK, UC-IF | (reference) |

### 2.13 Settings

| ID | Setting | Description | Source | Priority |
|---|---|---|---|---|
| ST-01 | Autostart | **File → Autostart** starts the app at user logon. The installer offers it too. | DOC#quick, CL 1.04/1.14 | **MUST** |
| ST-02 | Close to tray | **Window → Icon in the System Tray**. When on, closing the main window leaves the app running in the tray. When off, closing the window quits. | DOC#main-window | SHOULD |
| ST-03 | Update check | Occasionally queries the vendor site for a new version. The installer offers it at launch, and it can be disabled in settings. | PRIV, CL 1.04 | WON'T |
| ST-04 | Advanced | TTL override (CA-03), captive-portal detection (IC-09), intercepting third-party-injected packets (IC-10). INF: also block TCP 53 (IC-07) and flush the OS cache (IC-08); their UI location is unknown. | CL 1.27/1.31, CFG | see items |
| ST-05 | Interface-down handling | Global flag (RU-10). | DOC#rules, CFG | SHOULD |
| ST-06 | Server-import settings | URL list, test domain, servers checked concurrently (§2.16). | DOC#import, CFG | COULD |
| ST-07 | License key | **Help → License Key**, registered either for the current user or for **All users on this computer**. | DOC#service | WON'T |

### 2.14 GUI and tray behavior

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| GU-01 | Tray icon | Runs in the background with a tray icon. **Left-click** opens the main window. **Right-click** gives quick access to DNS Servers, Rules, and Exit. | DOC#quick | **MUST** (macOS: menu-bar item) |
| GU-02 | Main window | Menus: File, Configuration, Log, Window, Help. Toolbar: DNS Servers, Rules, Clear Display, Screen Log level, File Log level. Then the log pane, then a status bar showing the resolves-processed count and a version link. | DOC#main-window, SS:docs/main.png | SHOULD (lighter equivalent acceptable) |
| GU-03 | Configuration menu | DNS Servers, Rules, First Start (later "Configuration") Wizard, Service Manager, Advanced. | DOC, CL 1.27/1.31/1.43 | SHOULD |
| GU-04 | First Start / Configuration Wizard | Opens automatically on the first run with an empty profile, and can be rerun later. Choices: empty configuration (all queries unaltered); Google DoH for everything; Quad9 DNSCrypt for everything; NextDNS for everything (asks for the configuration ID, then checks the server and shows RTT); import servers from the web. Control D was added later. | DOC#quick, SS:docs/wizard.png, UC-NDNS, CL 1.43 | COULD |
| GU-05 | Pause / enable toggle | **Not present.** There is no documented global pause, master on/off switch, or "disable all rules". INF: users get the same effect by setting Default to Bypass and unchecking rules, or by exiting. | (absence) | SHOULD (not parity; a one-click pause is worth adding) |
| GU-06 | Notifications | **None documented.** There are no toasts or balloons for server failure or interface changes. | (absence) | COULD |
| GU-07 | Status indication | Server and pool rows are colored green or red after checks. The status bar shows a counter. No connection-status icon states are documented. | SS:docs/pools.png, SS:docs/main.png | SHOULD (tray icon reflecting active/paused/error is cheap) |

### 2.15 Configuration import/export and automation

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| CF-01 | Human-readable config file | The profile is XML. **File → Import Configuration**, **Export Configuration**, and **New Configuration**, which resets to defaults and deletes every server and rule. | DOC#log | **MUST** (our format may differ, e.g. TOML, but must be human-readable and importable/exportable) |
| CF-02 | `/SilentLoad` | A command-line switch that loads a new config file into the *running* instance without UI. | CL 1.19 | SHOULD (scriptable team rollouts) |
| CF-03 | Global configuration file | A `Configuration.xml` in the program folder supplies machine-wide configuration. Precedence relative to the per-user profile is unknown. | CL 1.19 | COULD |
| CF-04 | Imported hosts files | Copied into the profile folder and referenced by `file://` name (RU-04). | DOC#rules | SHOULD |

### 2.16 Server import from the web and checking

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| IM-01 | Import Settings | Fields: a URL list of resolver lists, **Test domain**, **Servers per time** (how many are checked concurrently), and **Load**. **Reset to Defaults** restores the defaults. The public screenshot shows the test domain `iana.org`, 15 servers per time, and three default URLs: the vendor's own list plus the DNSCrypt public-resolvers and relays lists (v2 in the screenshot; the current profile refers to v3). | DOC#import, SS:docs/import-settings.png, CFG (field names) | COULD |
| IM-02 | Import window | List of loaded servers (Name, Protocol, Address or URL, Status). **Check All** / **Check Marked**: rows turn green or red, and Status shows RTT or "Bad". Rows can be marked by checkbox, or by **Mark All** or Shift/Ctrl-select plus Space. Delete removes rows. Also **Import Marked**, **Reload**, **Settings**. | DOC#import, SS:docs/import-checked.png | COULD |
| IM-03 | List format | dnscrypt-resolvers markdown: `## <name>`, optional description lines, then one or more `sdns://` stamps (§3.7). The vendor's own list uses the same format. | SHIP, yogadns.com/resolvers/resolvers.md, DCP | COULD |

### 2.17 Service mode (Pro)

| ID | Feature | Description | Source | Priority |
|---|---|---|---|---|
| SM-01 | Run as OS service | The engine runs as a Windows Service, LocalSystem by default, so it works with no user logged on. Only administrators can start or stop it or change its configuration. | DOC#service | SHOULD (on macOS a privileged launchd daemon with an unprivileged UI agent is the natural equivalent; INF) |
| SM-02 | Service Manager | Shows status ("Service running"). Buttons: Start, Stop, Install, Uninstall. Shows the service account. **Import configuration from current user to service** copies the user's profile into the service. Also log Verbosity, Set log directory, a live log view, Help, and Exit. The service starts with an empty config. Changes needed a service restart until 1.44, which allows editing service settings from the main app without a restart. | DOC#service, SS:docs/service.png, CL 1.44 | SHOULD (in simplified form) |

### 2.18 Licensing tiers

| ID | Item | Description | Source | Priority |
|---|---|---|---|---|
| LI-01 | Basic (free) | One DNS server of any protocol; **two** customizable rules with unlimited hostname masks (INF: in addition to Default); NextDNS; full UI and logging. | PR | WON'T |
| LI-02 | Pro (paid) | Unlimited servers, pools, and rules; Windows service mode; email support and minor updates. Lifetime license per user (multiple PCs) or per PC (multiple users). Single license price, volume tiers, and a household license (up to 5 PCs, non-commercial). New installs get a 31-day Pro trial, then fall back to Basic. | PR, download page | WON'T |

### 2.19 Explicit non-features (useful for scoping)

None of the following has public evidence: rules matching on process, query type, client IP, or schedule; custom DNS answers or hosts overrides; general response caching; a global pause toggle; desktop notifications; log search, filter, or export; ODoH; upstream proxy support; per-server timeouts; blocklist subscriptions; DNS64 or any other rewriting.

---

## 3. Configuration data model (as observed)

### 3.1 Storage
- Per-user profile: `%APPDATA%\YogaDNS\Configuration.xml`, UTF-8 XML. Hosts files that rules import are copied into the same folder. (CFG, DOC#rules)
- An optional machine-wide `Configuration.xml` can sit next to the program (CL 1.19).
- The service has its own configuration, imported from a user profile through Service Manager (DOC#service).
- Window state, log verbosity and folder, autostart, update-check, and license settings are **not** in the observed profile. INF: they live elsewhere, such as the registry or a startup entry. This was not inspected.

### 3.2 Observed XML structure (fresh profile: settings plus Default rule only)

The shape is shown below. All values are replaced by type placeholders.

```xml
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<YogaDnsProfile file_format="{int}" product_id="{int}" product_min_version="{int}">
  <Settings ignore_rule_if_interface_down="{0|1}" blockTcpPort53="{0|1}" clearDnsCache="{0|1}"
            ttlMin="{int seconds}" ttlMax="{int seconds}"
            captivePortalDetection="{0|1}" interceptOthers="{0|1}">
    <DnsChecker testTarget="{hostname}" testsPerTime="{int}" importUrls="{URLs, newline-separated}" />
  </Settings>
  <Rule name="{string}" enabled="{0|1}" dnssec_local_validation="{0|1}" dnssec_reject_unsigned="{0|1}"
        hostnames="{pattern list}" action="{enum}" action_id="{int}"
        interface_id="{string}" interface_id_type="{enum}" interface_name="{string}" />
</YogaDnsProfile>
```

### 3.3 Entities and fields

**YogaDnsProfile** (root; the name echoes the "Profiles" mentioned in CL 1.01)

| Field | Type | Semantics |
|---|---|---|
| `file_format` | int | Profile schema version. |
| `product_id` | int | Product identifier. |
| `product_min_version` | int | Oldest app version that can load the file, as an integer-encoded version. INF: it is set by the newest schema feature the profile uses. |

**Settings** (one per profile)

| Field | Type | Semantics | Evidence |
|---|---|---|---|
| `ignore_rule_if_interface_down` | flag | Skip adapter-bound rules whose adapter is down (RU-10). | DOC#rules |
| `blockTcpPort53` | flag | Block plain DNS over TCP/53 (IC-07). | INF |
| `clearDnsCache` | flag | Flush the OS DNS cache (IC-08). | INF |
| `ttlMin`, `ttlMax` | int (s) | TTL override bounds (CA-03). | CL 1.27, INF |
| `captivePortalDetection` | flag | IC-09. | CL 1.31 |
| `interceptOthers` | flag | Intercept DNS packets injected by third-party filters (IC-10). | CL 1.31 |

**DnsChecker** (child of Settings; server import and check settings)

| Field | Type | Semantics |
|---|---|---|
| `testTarget` | hostname | Domain queried when checking servers ("Test domain"). |
| `testsPerTime` | int | Concurrent checks ("Servers per time"). |
| `importUrls` | text | Newline-separated list of resolver-list URLs. |

**Rule** (repeated; INF: document order is evaluation order; the Default rule is stored as a normal Rule named `Default`)

| Field | Type | Semantics | Evidence |
|---|---|---|---|
| `name` | string | Display name. Logs report it as `rule=<name>`. | CFG, DOC |
| `enabled` | flag | Unchecked rules are skipped. | CFG, DOC |
| `hostnames` | string | Mask list separated by `;` or newline (§4). INF: imported files appear as `file://<name>` tokens and `??SimpleHostnames??` as a literal token. | CFG, DOC, SS |
| `action` | enum | Observed: `bypass`. INF: also `process` and `block`; "Process via adapter" is probably `process` plus non-empty `interface_*` fields. | CFG, INF |
| `action_id` | int | Unknown. INF: either a numeric code for the action/sub-variant (e.g. block style) or a reference to the selected server or pool. | CFG |
| `interface_id` | string | Identifier of the adapter the rule is bound to or triggered by. Empty means system default. | CFG, CL 1.27 |
| `interface_id_type` | enum | How `interface_id` is interpreted. Observed: `id`. INF: other values cover **adapter name**, **DNS suffix**, and **Wi-Fi SSID**. | CFG, CL 1.27 |
| `interface_name` | string | Human-readable adapter name, shown as "Process via \<name\>". | CFG, SS |
| `dnssec_reject_unsigned` | flag | "Reject unsigned names" | CFG, DOC |
| `dnssec_local_validation` | flag | "Request and validate all signatures" | CFG, DOC |

**Not observed (no servers or pools in the profile).** The XML element and attribute names for servers, pools, and a rule's server reference are unknown. The logical model below comes from the UI.

| Entity | Fields (logical) |
|---|---|
| **Server** | `name` (string, unique in practice); `protocol` ∈ {Plain, Plain-TCP?, DNSCrypt, DoH, DoH3?, DoT, DoQ, NextDNS, Relay}; `address` (IP or `[IPv6]`, optional `:port`); `dnssec_supported` (flag); DNSCrypt: `public_key` (32-byte Ed25519 key, shown as colon-separated hex), `provider_name`, `disable_padding` (flag), `force_tcp` (flag); DoH: `url`, `hashes` (list of hex SHA-256); DoT/DoQ: `hostname`, `hashes`; NextDNS: `configuration_id`, `device_name`, `use_current_device_name` (flag), ULL option (1.16) |
| **Pool** | `name`; ordered or unordered `members` (references to Servers, including Relays). INF: type is implied by contents (relay+DNSCrypt = anonymized). |
| **Rule → upstream reference** | One of: a Server, a Pool, `Default` (adapter's DNS), or `None` (Block). |
| **Log settings** (location unknown) | `screen_level`, `file_level` ∈ {Disabled (file only), Errors Only, Normal, Verbose, Debug}; `log_folder` |
| **App settings** (location unknown) | `autostart`, `tray_icon` (close-to-tray), `update_check`, license |

### 3.4 Shipped engine defaults (`dnscrypt-proxy.toml`, product file)

These are relevant as YogaDNS's de facto internal defaults for DNSCrypt and DoH:
- No listener (`listen_addresses = []`); `max_clients = 250`.
- IPv4 and IPv6 servers allowed; DNSCrypt and DoH allowed; `require_dnssec = false`; `force_tcp = false`.
- `timeout = 2500` ms; `keepalive = 30` s; `cert_refresh_delay = 240` min.
- `ignore_system_dns = false`; `netprobe_timeout = 0`; `block_ipv6 = false`.
- `cache = false`. The cache tuning values are present but inert.
- `query_log` and `nx_log` format is tsv, with no file.
- No `[sources]` or `[static]` servers; forwarding, cloaking, blocklist, allowlist, and schedules all commented out.

INF: YogaDNS injects servers programmatically.

### 3.5 Import list format
- A markdown file. Each server starts with `## <name>`, followed by optional free-text description lines and one or more `sdns://` stamp lines.
- The vendor list at yogadns.com/resolvers/resolvers.md uses this format for a handful of well-known plain, DoH, and DoT entries. The bundled `public-resolvers.md` is the 2019 DNSCrypt list in the same format.

### 3.6 Trust anchor file (`root.key`)
- One DS record per line in zone-file presentation form: owner `.`, class `IN`, type `DS`, then key tag, algorithm (8), digest type (2), and hex digest.

### 3.7 DNS stamp (sdns://) essentials (DCP, dnscrypt.info/stamps-specifications)
- `sdns://` followed by base64url (no padding) of a binary blob. The first byte is the protocol ID:
  - `0x00` plain
  - `0x01` DNSCrypt
  - `0x02` DoH
  - `0x03` DoT
  - `0x04` DoQ
  - `0x05` ODoH target
  - `0x81` DNSCrypt relay
  - `0x85` ODoH relay
- Most types then carry an 8-byte little-endian `props` bitfield: 1 = DNSSEC, 2 = no logs, 4 = no filter. Relays carry no props.
- Fields are length-prefixed (LP). Multi-value sets use VLP, where the high bit marks "more follow".
- Fields per type:
  - Plain: addr
  - DNSCrypt: addr, pk (32 bytes), providerName
  - DoH: addr, hashes, host[:port], path, optional bootstrap IPs
  - DoT / DoQ: addr, hashes, host[:port], optional bootstrap IPs
  - Relay: addr
- `addr` may be empty for DoH, DoT, and DoQ.
- Ports: plain DNS defaults to 53 and DNSCrypt to 443; the stamp spec appends a port to `addr` only when it is non-standard. The hostname field's port defaults to 443 when omitted. DoT (RFC 7858) and DoQ (RFC 9250) normally use 853. INF: verify how YogaDNS treats DoT and DoQ stamps that carry no explicit port.
- INF: YogaDNS's "DNSSEC Supported" checkbox maps to props bit 1.

---

## 4. Rule-matching semantics

### 4.1 Hostname list syntax
- Entries are separated by `;` or line breaks; surrounding whitespace is tolerated (INF). **DOC**
- The entry kinds are:
  - an exact name, such as `www.example.com`
  - a leading-wildcard domain, such as `*.example.com`
  - `*` alone
  - a `file://<name>` reference to an imported hosts file
  - the `??SimpleHostnames??` keyword

  Sources: DOC; SS:docs/rule-ifs.png; SS:interfaces/rules1.png; CL 1.38.

### 4.2 Pattern semantics

| Pattern | Matches | Status |
|---|---|---|
| `*` | Every query name, including reverse-lookup names (`*.in-addr.arpa`) and single-label names. | **Documented** (Default rule), INF for single-label |
| `*.example.com` | All subdomains at any depth, e.g. `a.example.com` and `a.b.example.com`. | **Documented** (DOC#rules; UC-IF shows `test.corpdomain` matching `*.corpdomain`). Depth greater than 1 is INF. |
| `*.example.com` | **Also the apex `example.com` itself.** | **Documented by example.** In UC-SEC the rule lists `*.iana.org` (and another domain), and the log shows a query for `iana.org` handled by that rule. The main-window screenshot shows the same: rule "DNSSEC" lists `*.iana.org; ...`, and `iana.org` is processed with `rule=DNSSEC`. |
| `www.example.com` | Exactly that name. | INF (shown as an example entry; exact-match reading assumed) |
| `example.com` (no wildcard) | INF: the exact name only, not subdomains. | **Unknown.** Recommendation: implement exact match, and tell users that `*.example.com` covers apex plus subdomains. |
| `*.local`, `*.corpdomain` | Any name under a single-label pseudo-TLD. | **Documented** (examples) |
| `??SimpleHostnames??` | Single-label names with no dot, e.g. `fileserver`. | **Documented** (CL 1.38); exact definition INF |
| `file://<name>` | Every hostname listed in the imported file. Hosts-file IPs are ignored. INF: comment lines (`#`) are ignored, and each name is an exact match unless it contains wildcards. | **Documented** (DOC#rules), details INF |
| Mid-label wildcards (`ads*.example.*`) | **Unknown.** dnscrypt-proxy's blocklist syntax allows them, but there is no evidence that YogaDNS rules do. | Unknown. Recommendation: support only a leading `*.` and bare `*`. |
| Case | INF: case-insensitive (DNS semantics). | INF |
| Trailing dot | INF: query names are compared without the root dot. | INF |

### 4.3 Evaluation order
1. Rules are examined **top to bottom** in list order, and the **first match wins**. The Default rule is always last and catches everything (**DOC**).
2. A rule with **Enabled** unchecked is skipped (**DOC**).
3. If the rule is bound to an adapter, that adapter is down, and the global "Ignore the rule when its network interface is down" flag is set, the rule is skipped and evaluation continues (**DOC**).
4. If the rule has a network-presence trigger (adapter name, DNS suffix, or SSID; CL 1.27) that is not satisfied, the rule is inactive and skipped. (INF: semantics inferred from the changelog wording.)
5. Every query type is evaluated the same way: A, AAAA, PTR, and so on. PTR names such as `x.x.x.x.in-addr.arpa` are matched as ordinary names (SS:docs/main.png shows such a query going to the Default rule). There is no query-type condition.
6. Each captured copy of a query is evaluated independently (IC-04).

### 4.4 Interface down, with "ignore" unchecked
- **Undocumented.** INF: the rule still matches and resolution is attempted over the down adapter. That attempt fails, so the client sees a timeout or error, and the name is **not** leaked to another network.
- For ItsAlwaysDNS, make this explicit with a per-rule (or global) choice: *skip rule* vs *fail closed*.

### 4.5 Action × DNS Server → effective behavior

| Action | DNS Server | Effective behavior | Source |
|---|---|---|---|
| Process | named server or pool | Query that server or pool. The connection uses the system's normal routing (default interface). | DOC#rules, SS:nextdns/rule.png hint |
| Process | Default | Query the DNS servers of the system default interface. | DOC#rules, CL 1.01 |
| Process via *X* | named server or pool | Query that server or pool, with the socket bound to adapter *X*. | DOC#rules |
| Process via *X* | Default | Query adapter *X*'s own configured DNS servers through *X*. | DOC#rules, SS:interfaces/corp-rule.png |
| Bypass | (ignored) | Hand the original packet back to the OS unchanged, so it reaches whichever server the OS targeted. Logged as `bypass` and then `reply (direct)`. | DOC#rules, UC-IF |
| Block | None | Drop, so the client times out, or answer 0.0.0.0 (since 1.14). | DOC#rules, CL 1.14 |

Each rule can also set the DNSSEC flags. If validation fails, the answer is withheld (§2.7).

### 4.6 Worked example in YogaDNS terms (the ItsAlwaysDNS target scenario)

**Servers:**
- "Lab DNS": Plain, 10.0.10.53
- "Staging DNS": Plain, 10.0.20.53

**Rules, top to bottom:**
1. `Lab`: hostnames `*.lab.example` → Process (or Process via *GlobalProtect adapter*) → Lab DNS
2. `Staging`: hostnames `*.staging.example` → Process (or via the VPN adapter) → Staging DNS
3. `Default`: `*` → **Bypass**, leaving the query unchanged. Under full-tunnel GlobalProtect it then reaches the VPN-assigned DNS. A stricter alternative is **Process via *GlobalProtect adapter*** with DNS Server **Default**, which forces the VPN's DNS even if the OS would have tried another adapter's server.

Optionally, check "ignore rule when interface down", or bind rules 1–2 to the VPN adapter by name or DNS suffix (RU-11), so the lab rules only apply while the VPN is up.

Per §4.2, `*.lab.example` also covers the apex `lab.example`.

---

## 5. Requirements roll-up for ItsAlwaysDNS (priority view)

| Priority | Items |
|---|---|
| **MUST** | IC-01, IC-02, IC-05; SV-01; SO-01..03; RU-01, RU-02, RU-03, RU-06 (Process, Bypass), RU-07; DR-01, DR-02; NA-01; LG-01, LG-04; ST-01; GU-01; CF-01 |
| **SHOULD** | IC-03, IC-04, IC-06, IC-07 (TCP handling), IC-08, IC-12; SV-02; SO-05, SO-08, SO-09; PL-01, PL-03 (failover with health checks); RU-04, RU-05, RU-06 (Process via adapter, Block), RU-08, RU-09, RU-10, RU-11; NA-02, NA-03; LG-02, LG-03; BL-01, BL-02; ST-02, ST-05; GU-02, GU-03, GU-05 (pause, beyond parity), GU-07; CF-02, CF-04; SM-01, SM-02; CA-04 |
| **COULD** | Encrypted protocols (SV-03..08, SV-11, SV-12), DNSSEC (DS-*), pools' anonymized mode (PL-04, PL-05), TTL clamp (CA-03), response cache (CA-01), IM-*, GU-04, GU-06, LG-05..07, HO-01, BL-03, IC-09, IC-11, CF-03, RU-12, RU-14 (process/qtype match) |
| **WON'T** | NextDNS/Control D presets (SV-09, SV-10), ODoH (SV-13), proxy (SO-07), engine LB knobs (PL-06), engine blocklists (BL-04), IC-10, update check (ST-03), licensing (LI-*, ST-07) |

---

## 6. Open questions

1. **Server, pool, and rule→server XML schema.** The profile holds no servers or pools, so their element and attribute names, and the attribute that links a rule to its server or pool, are unknown. `action_id` might be that link, or an action sub-code.
2. **`action` enum values.** Only `bypass` was observed. The spellings for process, block, and process-via-interface are unknown.
3. **`interface_id_type` values.** Only `id` was observed. The values for name, DNS suffix, and SSID are unknown, as is the UI where the user picks between them.
4. **Network-presence trigger semantics (1.27).** Is a trigger a separate condition from the "Process via" binding, or the same field? Does an SSID trigger require the adapter to be up? How does it interact with the ignore-when-down flag?
5. **Interface-down with ignore unchecked:** does the query fail closed, or fall back? (Assumed fail closed.)
6. **Bare-domain masks:** does `example.com` without `*.` also match subdomains? (Assumed no.)
7. **Mid-label or multiple wildcards:** supported? (Assumed no.)
8. **Pool selection after 1.19:** random as the docs say, or best-server with background testing as the changelog says? What is the test interval and metric? Is there in-query failover?
9. **Block response:** where is the silent-drop vs 0.0.0.0 choice made (per rule, or global)? Are AAAA queries answered with `::`?
10. **DNSSEC failure response:** what does the client receive: a timeout, SERVFAIL, or an empty answer?
11. **Plain-TCP and DoH3:** separate protocol entries, or options on Plain and DoH?
12. **`blockTcpPort53` and `clearDnsCache`:** the exact behavior and the UI labels are inferred only.
13. **Captive-portal detection:** how detection works and what is relaxed while a portal is active.
14. **Bootstrap resolution of upstream hostnames** (DoH, DoT, and DoQ without an IP): which resolver is used, and is that lookup itself subject to the rules?
15. **Answer address and source port seen by the client** for processed queries: INF says the reply appears to come from the original server, but this is not documented. The log shows the engine using its own transaction IDs upstream.
16. **Global Configuration.xml precedence** over the per-user profile.
17. **Where app-level settings live** (autostart, tray, log levels, log folder, update check). They are not in the profile; the registry was not inspected.
18. **Basic-edition limit:** does "two rules" include the Default rule?
19. **Hosts-file parsing details:** comments, wildcards inside files, IDN/punycode handling, and whether a re-import replaces or adds.
20. **Driver mechanism.** The INF was not opened per the allowlist, so whether this is a WFP callout or an NDIS filter is unknown. It does not matter for a macOS-first build, but it may matter for the Windows port. The public description says only "system level".
21. **IPv6 capture details,** e.g. whether queries to IPv6 DNS servers and link-local resolvers are captured the same way.
22. **No documented behavior** for mDNS (`.local` over 5353), LLMNR, or NetBIOS. INF: only unicast port-53 DNS is in scope, and `*.local` rules apply only to unicast DNS queries for such names.

---

## 7. Sources

**yogadns.com (accessed 2026-10-12):**
- https://yogadns.com/ (HOME)
- https://yogadns.com/docs/ (DOC; anchors #intro, #install, #quick, #main-window, #servers, #server-edit, #dnscrypt, #doh, #dot, #doq, #nextdns, #rules, #rule-edit, #pools, #anonymized, #import, #check, #log, #service)
- https://yogadns.com/docs/interfaces/ (UC-IF)
- https://yogadns.com/docs/dns-leak/ (UC-LEAK)
- https://yogadns.com/docs/dnssec/ (UC-SEC)
- https://yogadns.com/docs/nextdns/ (UC-NDNS)
- https://yogadns.com/docs/use-cases.html
- https://yogadns.com/download/ (changelog, platforms)
- https://yogadns.com/pricing/, /pricing/buy.html, /pricing/volume-discount.html (PR)
- https://yogadns.com/screenshots/
- https://yogadns.com/legal/ (PRIV)
- https://yogadns.com/resolvers/resolvers.md (vendor import list)

**Screenshot images referenced as SS:** under https://yogadns.com/docs/ (main.png, dns-server.png, dnscrypt-dns.png, dot-dns.png, sdns.png, pools.png, rule-ifs.png, rule-list.png, wizard.png, import-settings.png, import-checked.png, service.png), /screenshots/ (dns-server-list.png, dns-server-pools.png, relays.png), /docs/interfaces/ (rules1.png, rules2.png, corp-rule.png, block.png, ignore.png), /docs/dnssec/ (rule.png, test.png), /docs/nextdns/ (server-nextdns.png, rule.png).

**dnscrypt-proxy / DNSCrypt:**
- https://dnscrypt.info/stamps-specifications
- https://github.com/DNSCrypt/dnscrypt-proxy (example config semantics, as mirrored in the shipped TOML)
- https://github.com/DNSCrypt/dnscrypt-resolvers (list format)

**Forums (FORUM):**
- https://discuss.privacyguides.net/t/proton-vpn-nextdns-via-yogadns/28947 (hosts-file rules in practice; list maintenance burden)
- https://discuss.privacyguides.net/t/are-there-any-apps-likeyoga-dns-for-windows/30899
- NextDNS help forum thread on the configuration-ID field (summarized from search results)
- https://www.comss.ru/page.php?id=7832 (Russian walkthrough; mostly corroborates the UI flow)

**Local (allowlisted):**
- `C:\Program Files (x86)\YogaDNS\` directory layout
- `dnscrypt-proxy.toml`, `public-resolvers.md`, `root.key`
- `%APPDATA%\YogaDNS\Configuration.xml` (field names only)

---

## Appendix A: Log line grammar (from published log examples)

```
line       := "[" timestamp "] " subject " - " event [" : " kvlist]
timestamp  := MM.DD HH:MM:SS            (app screen/file log)
            | YYYY.MM.DD HH:MM:SS       (service log)
subject    := query name | "root (.)" | (lifecycle lines have free text instead)
kvlist     := key "=" value { ", " key "=" value }
```

| Event | Keys and meaning |
|---|---|
| `request` | `type` (mnemonic such as A, AAAA, DNSKEY, DS; otherwise numeric, e.g. 12), `id` (client transaction ID), `server` (original destination IP:port), `program` (image name), `pid` |
| `process` | `server=<friendly name> (<protocol>[, pool <pool>][, relay <relay>], <address or URL or NextDNS config ID>)`, `interface=<adapter name> (<local IP>)` (only when bound), `rule=<rule name>` |
| `bypass` | `rule=<rule name>` |
| `reply` | `type`, `id` (INF: engine's upstream ID), `ips=<comma-separated addresses>` (may be empty) |
| `reply (direct)` | Same keys; the answer to a bypassed query, as returned by the original server |
| `DNSSEC request` | `type=DNSKEY` or `DS`, `id`; subject is the zone being validated |
| `DNSSEC check passed` / `DNSSEC check failed` / `DNSSEC check failed (answer is not signed)` | Final validation outcome for the subject |
| Lifecycle lines | App started (version, edition); driver version running; engine started; embedded dnscrypt-proxy version; network engine started; service-mode start with account |

For ItsAlwaysDNS, a structured equivalent with the same information content is recommended: timestamp, qname, qtype, client process and PID where obtainable, original server, matched rule, action, upstream (with pool and member), interface, latency, rcode, and answers.
