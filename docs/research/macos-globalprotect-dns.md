# macOS + GlobalProtect (full tunnel): why per-domain DNS breaks, and how ItsAlwaysDNS should intercept

Status: research note, 2026-10-12. No code changes. Everything here is from public sources (cited
inline, full list at the end) plus reading Apple's open-source `configd`, `mDNSResponder` and `xnu`.

Confidence tags used throughout:

- **[V]** verified: read directly in vendor docs or Apple/XNU/project source.
- **[R]** reported: third-party reports such as forum threads, GitHub issues or vendor KBs for other products.
- **[I]** inference: our reasoning. It has not been confirmed and needs a test on a real Mac.

---

## 0. TL;DR

- **GP 5.1.4+ on macOS** has no kernel extension. Its data path is a plain `utun` owned by PanGPS
  (**[I]** not an `NEPacketTunnelProvider`, so `includeAllNetworks`/`enforceRoutes` don't apply).
  One system extension, `com.paloaltonetworks.GlobalProtect.client.extension`, provides:
  - a **DNS proxy** (split DNS, and app-exclude split tunnel),
  - **App-proxy** per-app VPN providers (split tunnel by app or domain),
  - a **content filter** (the Enforcer).

  The sysext is opt-in in the installer and typically MDM-approved on modern fleets. macOS has no
  equivalent of Windows' "Resolve all FQDNs using tunnel DNS".
- **Most likely reason `/etc/resolver` is ignored [V code, I attribution]:**
  - mDNSResponder gives an app's question a **ServiceID** when NECP says the app's traffic is
    flow-diverted to an NE app proxy. ServiceID questions may only use that VPN's *service-specific*
    resolver; unscoped resolvers, including every `/etc/resolver` file, are never considered.
  - GP's app-proxy split-tunnel provider fits that exactly, and GP's DNS proxy can additionally
    re-steer queries.
  - **[I]** Old Intel Macs probably work because they run old GP, kext mode, or GP with the sysext
    never approved, so their questions stay unscoped.
  - `dig` works because it never asks mDNSResponder.
- **Consequence:** strategies 2 and 3 (resolver config) **cannot** beat ServiceID scoping. What can is
  interception *after* server selection, routing by query name: pf (S1) or our own DNS proxy (S5).
- **Recommended default on GP Macs: S1 (pf)**:
  - anchor `com.apple/itsalwaysdns`, `quick` rules, IPv4 + IPv6;
  - listener on a high loopback port, never 53;
  - upstream source ports 30000–30999;
  - original destination via **DIOCNATLOOK (84-byte Darwin struct, `0xC0544417`, `PF_OUT`,
    `proto_variant=1` for UDP)**;
  - a fail-safe guardian.

  Layer **S2** (SCDynamicStore supplemental → `127.0.0.1:<port>`, `InterfaceName "*"`) on top. It is
  the default on non-GP networks.
  - **S3:** flag-only last resort.
  - **S4:** per-upstream option.
  - **S5:** promoted to the roadmap (Apple's TN3165 says pf "is not API" and points to
    `NEDNSProxyProvider`).
  - **Ask IT to add the lab zones to Prisma Access "Resolve Internal Domains" in parallel.**
- **Biggest unknown:** if GP's NE providers forward DNS *inside* their own tunnel code, pf never sees
  a port-53 packet. Test 1 in §8 settles it in five minutes with
  `tcpdump -i pktap,all -k NP port 53`.

---

## 1. How GlobalProtect implements its tunnel and DNS on macOS

### 1.1 Kernel extension and then utun with a system extension

- **[V]** GP app **5.1.4+** on macOS 10.15.4+ "will not use the kernel extensions
  (`com.paloaltonetworks.kext.pangpd`)" and instead "will use any of the available utun interfaces
  provided by macOS as the virtual adapter" (PA "Download and Install the GlobalProtect App for macOS",
  6.x user guides). Earlier builds used the `pangpd` kext. University helpdesks still document "stale
  enforcer kext" problems left behind by it. **[I]** Old installs in that mode are one candidate for
  the "works on older Intel Macs" observation.
- **[V]** GP also ships **one system extension**, `com.paloaltonetworks.GlobalProtect.client.extension`
  (Team ID `PXPZ95SK77`, container app `com.paloaltonetworks.GlobalProtect.client`). PA's MDM docs
  show that this single sysext provides several Network Extension provider types, each enabled by its
  own MDM payload:

  | MDM payload (PA Jamf docs) | NE provider type it implies | GP feature |
  |---|---|---|
  | Content Filter: Socket Filter + Network Filter, both `...client.extension` | `NEFilterDataProvider` (socket filter) + `NEFilterPacketProvider` (packet filter) | "Enforce GlobalProtect Connections for Network Access" (the Enforcer) |
  | **DNS Proxy**: provider `...client.extension`, ProviderConfiguration `{globalprotect-spdns-uuid: …}` | **`NEDNSProxyProvider`** | **Split DNS** |
  | VPN, Per-App VPN, "Custom SSL", **Provider Type = App-proxy**, CustomData `globalprotect-spapp-uuid` | `NEAppProxyProvider` (per-app VPN app proxy) | Split tunnel by **application** |
  | Same as above with `globalprotect-spdomain-uuid` | `NEAppProxyProvider` | Split tunnel by **destination domain** |

  The PA docs give no packet-tunnel payload for the main full tunnel.
- **[V]** PA release notes name the DNS proxy directly. GPC-25121 (6.2.8-h9): "the GlobalProtect DNS
  proxy Network Extension on macOS endpoints failed to start … This prevented split-tunnel **exclude
  applications** from functioning correctly." **So the DNS proxy is in play for app-based split tunnel
  as well, not only for "split DNS".** Other macOS DNS fixes are GPC-18907 (6.1.3, GP did not query
  the secondary DNS server, which means GP itself chooses the upstream server) and GPC-24515
  (6.3.3-h7, internal IPv6 domains with split tunnel).
- **[V]** Installer default: the "GlobalProtect System extensions" choice is **disabled by default**.
  Users or MDM must approve the sysext, and split tunnel and Enforcer do not work without it. MDM
  (Jamf or Intune) can pre-approve it, and on macOS 15+ it can be made non-removable (GP 6.2.6+).
- **[I] The main full tunnel is probably *not* an `NEPacketTunnelProvider`.** The PanGPS root daemon
  appears to own a raw `utun` (a root process can open `com.apple.net.utun_control` without NE) and to
  program routes and SCDynamicStore itself. Evidence:
  1. PA documents no packet-tunnel MDM payload.
  2. In an Apple DTS forum thread (2021), `scutil --nc list` showed
     `VPN (com.paloaltonetworks.GlobalProtect.client) "GlobalProtect"` as **(Disconnected)** while the
     tunnel was up and passing traffic. That NE configuration is the app-proxy or split-tunnel config,
     not the data path.
  3. GP publishes its DNS under a non-UUID service ID, `State:/Network/Service/gpd.pan/DNS`
     (rakhesh.com, updated 2024). NE-managed VPNs use UUID service IDs.

  Consequences: `includeAllNetworks`, `enforceRoutes` and `excludeLocalNetworks` (all
  `NEVPNProtocol` properties) almost certainly **do not apply** to the GP data path, and **we found no
  public source saying GP uses them.** "Full tunnel" for GP means routes in the ordinary routing table
  (default or 0/1+128/1 via `utunN`), plus the optional Enforcer content filter. `doctor` should
  confirm this on each Mac (§6).
- **[R]** Reported GP DNS dictionaries vary. rakhesh.com showed `State:/Network/Service/gpd.pan/DNS`
  with `ServerAddresses`, `SearchDomains` and `SearchOrder = 50000`, which made GP resolver #1. A GP
  5.2.13 / macOS 13.5 report (tailscale#9243) showed a GP DNS dict with **`ServiceIdentifier = 2`** and
  **`SupplementalMatchDomains = [""]`** (an empty match domain, meaning "all domains"). A
  `ServiceIdentifier` is what makes configd build a **service-specific (VPN-scoped) resolver** (§2).
  rakhesh also reports that "GlobalProtect over-writes the DNS settings periodically", so any edit to
  GP's keys gets reverted.
- **[R]** Apple Silicon: GP has been native since 5.2.6. On Apple silicon a third-party kext needs
  Reduced Security plus a 1TR boot (Apple Platform Security guide), so in practice **every Apple-silicon
  Mac runs GP in utun + sysext mode.** Older Intel Macs can still run old GP builds, kext mode, or GP
  with the sysext never approved.

### 1.2 GP DNS settings that exist (and the one that doesn't on macOS)

- **[V]** "Resolve all FQDNs using DNS servers assigned by the tunnel" is **Windows-only**. iOS has its
  own "Resolve All FQDNs Using the Tunnel DNS Server (iOS only)". macOS has neither.
- **[V]** On macOS, DNS behavior comes from the gateway's **Split Tunnel Option**:
  - **Network Traffic Only**: domain include/exclude rules apply to app traffic only, and "all DNS
    traffic goes through the VPN tunnel irrespective of the split tunnel."
  - **Both Network Traffic and DNS** (split DNS; GP 5.2+, macOS 10.15.4+, content release
    8284-6139+): the domain rules also decide DNS. "For Windows and macOS endpoints, the corresponding
    traffic for DNS queries is automatically sent to the virtual adapter … traffic for DNS queries sent
    to the physical adapter is sent to the physical adapter." In other words, **GP's DNS proxy picks
    the upstream server and the interface.**
- **[V]** "No direct access to local network" is a gateway setting for Windows, Mac and Linux. It
  sends LAN-subnet traffic into the tunnel. This matters if any lab DNS server sits on the user's LAN
  (strategy 4).
- **[V]** Prisma Access has a server-side **Internal Domain List** (wildcards such as `*.acme.local`
  are supported, each list with its own primary and secondary DNS servers). Prisma's DNS proxy uses it
  to resolve internal domains. **If IT will add `*.lab.example → 10.0.10.53` there, the problem
  disappears for every client OS with no client software.** This is worth asking for in parallel.

### 1.3 Community threads and workarounds people used

- **[R]** Overwriting GP's key: `sudo scutil` → `get State:/Network/Service/gpd.pan/DNS` →
  `d.remove SearchDomains` → `d.add ServerAddresses * <home DNS>` → `set …`, run **hourly from cron**
  because GP rewrites it (rakhesh.com). Raising `SearchOrder` on another service did *not* help.
- **[R]** Tailscale and GP together: internal GP domains stopped resolving until the reporter removed
  the empty `""` entry from Tailscale's `SupplementalMatchDomains` via scutil (tailscale#9243). This
  shows that two "match everything" supplemental resolvers fight each other.
- **[R]** DNSFilter (macOS Roaming Client v2.2+, which is itself a DNS-proxy sysext) says internal
  domains fail with GP connected. It calls this a platform limitation: macOS lets only one DNS proxy
  own DNS. That is not an Apple statement (see §3.5). A DNSFilter user (GP 6.3.3, macOS 14/15/26) sees DNS break about 40% of the time after an
  on-demand GP tunnel comes up, and restarting mDNSResponder fixes it.
- **[R]** Several LIVEcommunity threads (403 to automated fetch, so titles and snippets only) describe
  "all DNS goes down the tunnel" on macOS and GP periodically overriding resolvers. Nobody reports a
  clean way to make `/etc/resolver` beat GP on modern GP.

---

## 2. Why `/etc/resolver/<domain>` is ignored while GP is connected

First, the baseline. `/etc/resolver/*` files are read by configd (`dnsinfo_flatfile.c`) and appended
to the **unscoped** resolver list of `dns_config`. They are consumed **only by mDNSResponder**, which
serves `getaddrinfo`, `DNSServiceGetAddrInfo`, Network.framework, CFNetwork and NSURLSession.
`dig`, `host` and `nslookup` read `/etc/resolv.conf` and send UDP/TCP 53 themselves, so
**`dig @10.0.10.53` working proves only reachability. It never exercises the path that is failing.**
Use `dscacheutil -q host -a name x.lab.example` or `dns-sd -G v4 x.lab.example` to test the real path.

The plausible mechanisms below are ranked by how well they fit "fine on old Intel or old GP, broken on
current Apple-silicon Macs with GP connected, `dig @lab` OK".

### 2.1 How mDNSResponder picks a server (the code)

**[V]** `mDNSCore/mDNS.c`, `DNSServerMatch()` and `GetBestServer()`:

```c
if (((d->scopeType == kScopeNone)      && (!InterfaceID && ServiceID == -1)) ||
    ((d->scopeType == kScopeInterfaceID) && d->interface == InterfaceID)      ||
    ((d->scopeType == kScopeServiceID)   && d->serviceID == ServiceID))
    return mDNStrue;
```

- An **unscoped** question (no interface, `ServiceID == -1`) considers **only unscoped servers**. This
  is where `/etc/resolver` and unscoped supplemental resolvers live.
- A question scoped to an **interface** considers only that interface's scoped resolvers.
- A question with a **ServiceID** considers **only** resolvers whose `scopeType == kScopeServiceID`
  and whose service ID matches. These are the "service-specific" resolvers configd builds from DNS
  dicts carrying `ServiceIdentifier` (`add_service_specific_resolvers()` in configd's
  `dns-configuration.c`). That function **never merges supplemental match domains or `/etc/resolver`
  entries** into them.
- Within the eligible set, **longest suffix match wins** (`BetterMatchForName`). Ties go to resolver
  `order` and then penalty time; the newer Querier path, `mdns_dns_service.c` @1310, compares `order`
  explicitly. `order` matters only between equal-length matches. A VPN's `""` (match-all)
  supplemental or default resolver therefore does **not** beat `/etc/resolver/lab.example` for
  `x.lab.example` **as long as both are in the same scope**.
- The question's `ServiceID` comes from the platform's NECP-based route policy for the *requesting*
  process (`mDNSPlatformGetDNSRoutePolicy` in `mDNSMacOSX/uDNSPathEvaluation.c`, invoked from
  `InitCommonState`): flow-divert unit → `ServiceID`, otherwise a scoped interface → `InterfaceID`.
  The same code can mark a question `BlockedByPolicy`, which logs
  `ShouldSuppressUnicastQuery: … (blocked by policy)`. A `nw_resolver_config` (encrypted-DNS profile
  or Private Relay) takes precedence over all of this.
- `scutil --dns` prints these three lists separately: "DNS configuration", "DNS configuration (for
  scoped queries)", and "DNS configuration (for service-specific queries)".
- mDNSResponder logs every server choice at default level:
  `[R..->Q..] GetServerForQuestion: … DNS server <ip>:<port> … (Scope <ifname>:<ifid>:<ServiceID>) for <name>`.
  The IP and name are `<private>`-redacted, but **the scope and ServiceID are public**, so
  `log stream --predicate 'process == "mDNSResponder" AND eventMessage CONTAINS "GetServerForQuestion"'`
  tells us whether queries are VPN-scoped. A ServiceID other than `-1` means "M1 below".
  mDNSResponder 2600.x also logs info-level lines `service ID is set ->service_ID:[N]`,
  `DNS Route Policy has changed the scoped ifindex` and `NEDNSProxy state update -- running:`.

### 2.2 Candidate mechanisms

**M1. VPN-scoped questions (ServiceID) skip all unscoped resolvers.** Fit: **highest**. This is the
only mechanism that cleanly explains "`dig @10.0.10.53` works, but `getaddrinfo` ignores
`/etc/resolver`".
- **[V]** In mDNSResponder `uDNSPathEvaluation.c` (tag 2600.140.3), `mDNSPlatformGetDNSRoutePolicy()`
  runs an NW path evaluation **as the requesting app** (pid, uuid, euid).
  - If `nw_path_get_flow_divert_unit(path) != 0`, meaning the app's traffic is flow-diverted to an
    NE app proxy or per-app VPN, it sets **`q->ServiceID`**.
  - Otherwise `nw_path_copy_scoped_interface()` may set `q->InterfaceID`.

  Combined with §2.1, a flow-diverted app's questions see **only GP's service-specific resolver**.
  `/etc/resolver` and every unscoped supplemental resolver are never considered.
- **[V]** GP ships exactly such a provider: App-proxy per-app VPN payloads for split tunnel by
  **application** and by **domain** (§1.1). **[I]** Domain-based split tunnel can only work if GP
  sees essentially all apps' flows, so its per-app rules likely cover all apps. Every app's DNS then
  becomes GP-scoped.
- **[R]** GP's DNS dict has been observed carrying `ServiceIdentifier = 2` and
  `SupplementalMatchDomains = [""]` (tailscale#9243). `ServiceIdentifier` is precisely what makes
  configd build a service-specific resolver.
- **[R]** Apple forum 728558: an `NEAppProxyProvider` with `DNSSettings` made mDNSResponder log
  `ShouldSuppressUnicastQuery: … (blocked by policy)` for covered apps, and mixing it with a DNS proxy
  (GP's exact combination) caused DNS trouble.
- `dig` is unaffected because it never asks mDNSResponder.
- **[I]** This explains the Intel/Apple-silicon split. GP's sysext is **opt-in** in its installer, so
  older Intel installs often never approved it (no app proxy, unscoped questions, `/etc/resolver`
  works). MDM-managed Apple-silicon Macs get it pre-approved.
- Detect it with `scutil --dns`: a "DNS configuration (for service-specific queries)" section holding
  GP's servers. mDNSResponder logs show `service ID is set`, and `GetServerForQuestion … (Scope
  <if>:<id>:<ServiceID ≠ -1>)`.

**M2. GP's DNS proxy (`NEDNSProxyProvider`) re-sends queries where *GP* decides.** Fit: plausible,
but only partly consistent with the evidence.
- **[V]** GP has a DNS proxy provider (§1.1), used for split DNS and, per GPC-25121, also for
  app-based split-tunnel excludes. PA documents that GP sends DNS to the virtual or physical adapter
  per its own domain rules.
- **[V]** While any NE DNS proxy runs, "all Do53 queries are diverted to the DNS proxy by the kernel".
  That is a comment in mDNSResponder `QuerierSupport.c`. Apple's doc says each flow is "a socket
  opened by an app to UDP port 53 or TCP port 53", so **`dig`'s socket is diverted too**: it gets its
  own flow, and a forum poster confirms dig is still intercepted.
- **[V]** A DNS proxy cannot decline flows: returning false discards them (DTS, 665480/685379). It
  sees the original `remoteEndpoint` (the server mDNSResponder picked) and may send anywhere.
- **Consequence:** since `dig @10.0.10.53` works, *if* GP's proxy is running it evidently forwards
  explicitly addressed queries to their original destination, at least for `dig`. M2 alone then
  wouldn't break `/etc/resolver` unless GP treats mDNSResponder-originated flows (which are
  `SO_DELEGATED` to the app and tagged with the qname via `ne_session_set_socket_attributes`)
  differently from raw ones. **[I]** Possible, not proven. Treat M2 as a contributor and an
  interference risk for our own sockets, not as the primary cause.
- **[I, from xnu]** `net.necp.pass_loopback` defaults to pass-all, so flows to **127.0.0.1 are not
  diverted** to any DNS proxy. A loopback resolver address therefore escapes M2, which is relevant for
  strategies 2 and 3.

**M3. Interface-scoped questions.** Fit: medium. Apps or frameworks that pin to an interface issue
scoped questions, and those see only scoped resolvers. **[V]** `/etc/resolver` files are unscoped
unless they say `interface …` or `flags scoped`. SCDynamicStore supplemental dicts with
`InterfaceName "*"` are replicated into every interface's scoped set (§5.2). That is one concrete
reason strategy 2 can beat `/etc/resolver`. It helps against M3, and by pointing at 127.0.0.1 also
against M2, but **not against M1**.

**M4. GP claims the default resolver or a `""` match domain.** Fit: low on its own. By §2.1 a more
specific supplemental domain still wins inside the same scope. Quinn (DTS) attributes "VPN DNS wins
for everything" to the VPN claiming the default route or setting an empty match domain. That is
true for names that have *no* more specific resolver, not for our lab domains, unless M1 or M2 is
also in play.

**M5. Encrypted DNS paths bypass all port-53 tricks.**
- **[V]** DDR (RFC 9462) is on by default since iOS 16 / macOS 13. mDNSResponder asks the configured
  resolver for `_dns.resolver.arpa` SVCB and, if it is designated, switches to DoT/DoH.
- **[R]** Encrypted-DNS configuration profiles (`com.apple.dnsSettings.managed`, e.g. Quad9 or
  Umbrella). On a macOS 26 report, Apple's reply blamed the Quad9 profile for `/etc/resolver` breakage.
- **[V]** A `nw_resolver_config` takes precedence over the ServiceID and interface logic. That covers
  an encrypted-DNS settings payload, an `NEDNSSettingsManager` app, and Private Relay.
- **[V, DTS]** A DNS proxy and a `com.apple.dnsSettings.managed` payload are mutually exclusive.
- Also iCloud Private Relay or "Limit IP Address Tracking", and browsers' own DoH. None of these
  touch port 53, so pf can't see them. **[I]** Our daemon must answer `_dns.resolver.arpa`
  (SVCB/type 64) queries it intercepts with NODATA, so mDNSResponder never upgrades past us via DDR.

**M6. macOS 26 private-TLD regression.** **[R]** One report on 26.3.1 (FB22280434): `/etc/resolver`
for non-IANA TLDs (`.internal`, `.test`, `.lan`, `.home.arpa`, …) gets `No Such Record` and no packet
leaves. Workarounds reported: add an explicit `domain <name>` line, or use a non-53 port. Irrelevant
if the lab zones sit under a real public TLD. Note it in `doctor` anyway.

**Bottom line [I]:** on a current, MDM-managed Apple-silicon Mac, **M1 (ServiceID scoping caused by
GP's app-proxy split-tunnel provider) is the most likely culprit, with M2 (GP's DNS proxy) as a
possible contributor.** M1 is applied *inside mDNSResponder's server selection*, so **no resolver
configuration we can write can fix it**. That rules out `/etc/resolver`, SCDynamicStore supplementals
(strategy 2), and primary override (strategy 3) unless we rewrite GP's own service-specific dict.
What does work is something that acts **after** selection, on the query itself:
- pf (strategy 1),
- a DNS proxy of our own (strategy 5), or
- IT adding the lab zones to Prisma Access.

---

## 3. Feasibility of our five strategies with GP connected

### 3.0 The kernel fact that decides most of this

**[V] Network Extension proxies (DNS proxy, app proxy, transparent proxy) take over flows at the
*socket* layer, before IP output, so pf never sees the original packets.** XNU
`bsd/netinet/flow_divert.c`: when NECP assigns a socket to a flow-divert provider,
`flow_divert_pcb_init()` sets `SOF_FLOW_DIVERT` and swaps the socket's `so_proto` to
`g_flow_divert_in[_udp]_protosw`. Its `pru_send` is `flow_divert_data_out`, which ships the bytes to
the provider over a kernel control socket. `ip_output()` and therefore `pf_test()` never run for that
socket. pf only sees whatever the **provider** emits afterwards, if the provider re-originates the
flow through ordinary kernel sockets.

Content filters (`NEFilterDataProvider` socket filter = `cfil`, `NEFilterPacketProvider`) observe and
can drop traffic, but they do not re-route it.

### 3.1 Strategy 1: pf `route-to lo0` + `rdr on lo0` + DIOCNATLOOK

**Why it is the right primary.** It acts on the query *after* every selection decision (/etc/resolver,
ServiceID scoping, GP's choice of server). We route by **QNAME**, so it does not matter which server
mDNSResponder or GP picked. Unmatched queries go to the recovered original destination, so behavior
for everything else is unchanged. It is the macOS analogue of what YogaDNS does with WFP.

**Does pf see packets routed to a GP `utun`?**
- **[V]** Yes, for packets that reach `ip_output`. In XNU `ip_output.c` (xnu-12377.1.9, L1121–1131)
  the pf hook runs with the interface the route chose (`utunN`), before the NECP policy checks and
  IPsec. `pf_af_hook` skips only coprocessor and management interfaces.
- **[I]** GP's data path is a plain utun (§1.1), so mDNSResponder → tunnel-DNS packets are catchable.
- **[V]** pf does **not** see flows taken over by an NE flow-divert provider (§3.0): DNS proxy, app
  proxy, or transparent proxy. If GP's app proxy or DNS proxy takes mDNSResponder's (delegated) DNS
  socket, pf sees only what **GP's extension re-emits**. If GP re-emits through ordinary sockets, we
  still catch it, now addressed to GP's chosen server, and QNAME routing still works. **If GP pushes
  those queries into its tunnel in-process, pf sees nothing.** That is the #1 unknown (§8, test 1).
- **[R]** sshuttle has open, root-cause-less failures with full-tunnel VPNs:
  - #864: WireGuard full tunnel on Ventura. rdr states are created but replies "never reach lo0".
  - #1015: Zscaler. Traffic routed to `utun4` isn't intercepted until an `en0` route is added.
    **[I]** Zscaler likely captures at the NE flow layer, consistent with §3.0.

**Does `route-to lo0` + `rdr on lo0` still work on 14 / 15 / 26?**
- **[R]** Yes. sshuttle uses exactly this on Sequoia 15.x and Tahoe 26.2/26.3, Apple silicon
  (issue #975) and is still being patched in Sept–Oct 2026 (PRs #1253 and #1270).
- **[R]** Known breakers:
  - A `com.apple.internet-sharing` anchor left in the main ruleset by Internet Sharing or by Docker
    Desktop's "kernel networking for UDP" (#975).
  - Cloudflare WARP's later `com.cloudflare.warp_svc` anchor with `quick` rules (#1036). pf is
    last-match-wins, so **all our rules must be `quick`**.
  - Mullvad saw pf misapplying rules in Sonoma betas.
  - A TCP `route-to lo0` throughput stall (14.x, forum 694804). This doesn't matter for DNS.
- **[V]** `set skip on lo0` anywhere (pf.conf(5) even uses it as an example) makes `pf_test` return
  PASS immediately on lo0, so **`rdr on lo0` never fires**. `doctor` must check
  `pfctl -s Interfaces -i lo0 -v`. Don't "fix" it sshuttle-style by reloading the main ruleset.
- **[V]** Bare `route-to lo0` works. `pf_route()` keeps `ip_dst`, re-runs
  `pf_test_mbuf(PF_OUT, lo0)`, then `ifnet_output(lo0)`. Packets routed more than 3 times are dropped.
  `route-to (lo0 127.0.0.1)` (mitmproxy docs) behaves the same.
- **[V]** UDP replies: the rdr state stores `lan = 127.0.0.1:ours` and `gwy = orig_dst:53`. Our
  `sendto` reply on lo0 is reverse-translated so the client sees `orig_dst:53`. sshuttle depends on
  this.

**Is loading into `com.apple/*` still valid?**
- **[V]** Stock `/etc/pf.conf` has `scrub-anchor`, `nat-anchor`, `rdr-anchor` and `dummynet-anchor`
  `"com.apple/*"`, plus `anchor "com.apple/*"` and `load anchor "com.apple" from
  "/etc/pf.anchors/com.apple"` (which holds `200.AirDrop/*` and `250.ApplicationFirewall/*`).
  `pfctl -a com.apple/itsalwaysdns -f -` loads both the rdr and filter parts into that child.
- **[V]** Wildcard children are evaluated in path order (`pf_anchor_compare`), so ours runs **after**
  Apple's numbered anchors.
- **[I]** It survives other tools running `pfctl -f /etc/pf.conf` (sshuttle's tail-appended anchor
  references do not). `pfctl -F all` still wipes it.
- **[V]** It does not "hide" us. XNU treats only `com.apple`, `com.apple/250.ApplicationFirewall`,
  `com.apple/200.AirDrop` and `com.apple.internet-sharing*` as Apple-owned, so our anchor counts as
  custom pf rules (`NET_FILTER_EVENT_PF`, `net_filter_event.c`).
- **[R]** A 26.5.2 update overwrote a modified `/etc/pf.conf` with Apple's template, so **never edit
  pf.conf**. If `pfctl -sn` lacks `rdr-anchor "com.apple/*"` (main ruleset not loaded), reload the
  *stock* file and warn.

**pf enable refcount** (XNU `pf_ioctl.c` L1615–1695):
- **[V]** `DIOCSTARTREF` (`pfctl -E`) returns a u64 token (recording pid and name) and enables pf.
  `DIOCSTOPREF` (`pfctl -X <token>`) releases it, and pf stops when the count reaches 0.
- **[V]** **`pfctl -d` by anyone stops pf, zeroes the count and invalidates every token.**
- **[V]** `pfclose` does not release tokens, so a crashed daemon leaks a reference. On startup, list
  them (`pfctl -s References` / `DIOCGETSTARTERS`) and release our stale ones.
- **[R]** The Application Firewall holds such a token too.
- Use the ioctls directly: `DIOCSTARTREF = 0x40084408` (`_IOR('D',8,u_int64_t)`) and
  `DIOCSTOPREF = 0xC0104409` (`_IOWR('D',9,{u64 token; u64 refcount})`). Don't parse
  `pfctl -E` stderr (`Token : N`).

**Apple's position (contradicts our ranking).** **[V]** TN3165 "Packet Filter is not API" (Feb 2024)
says not to ship products built on pf. It names Internet Sharing, AirDrop, Xcode device networking
and Mac Virtual Display as pf users we can break. It points DNS interception at
`NEDNSProxyProvider`. For an internal developer tool this is acceptable risk, but it must be a
documented risk with a kill switch and an NE roadmap (§6).

**Proposed rules** (load with `pfctl -a com.apple/itsalwaysdns -f -`; port 53535 and the source
range are examples). **[I]** These are derived from sshuttle's templates plus the fixes above:

```
# --- translation (evaluated via rdr-anchor "com.apple/*") ---
rdr pass on lo0 inet  proto { udp tcp } from any to ! 127.0.0.0/8 port 53 -> 127.0.0.1 port 53535
rdr pass on lo0 inet6 proto { udp tcp } from any to ! ::1         port 53 -> ::1       port 53535

# --- filter (evaluated via anchor "com.apple/*"); all quick, first match wins ---
# 1. our own upstream sockets: bound to a fixed range below the ephemeral range
pass out quick proto { udp tcp } from any port 30000:30999 to any port 53 keep state
# 2. steal every other outbound DNS packet, whatever interface (en0, utunN, ...) it was routed to
pass out quick on ! lo0 route-to lo0 inet  proto { udp tcp } from any to ! 127.0.0.0/8 port 53 keep state
pass out quick on ! lo0 route-to lo0 inet6 proto { udp tcp } from any to ! ::1         port 53 keep state
```

Notes:
- `on ! lo0` prevents re-matching when `pf_route` re-tests on lo0.
- Excluding `127/8` and `::1` leaves local resolvers alone, including our own SCDynamicStore
  supplemental at 127.0.0.1.
- IPv6 rules are required, or queries to v6 resolvers escape.
- **[I] Optional hardening:** `tag IADNS` on the route-to rules and `tagged IADNS` on the rdr rules,
  so we never redirect genuine local-destination DNS on lo0. This needs a hardware test (mbuf pf tags
  through loopback).

**Fail-safe (important).** If the daemon dies with these rules loaded, **every DNS query on the Mac
is redirected to a closed port**. Mitigations, all needed:
1. launchd `KeepAlive`.
2. A tiny guardian process (fork at start, holding a pipe) that flushes `com.apple/itsalwaysdns` and
   releases our token when the pipe hits EOF.
3. On start, flush any stale anchor and tokens before loading.
4. Health-check our listener and auto-unload on repeated failures.
5. A one-shot `itsalwaysdns panic` command that removes everything.

### 3.2 Strategy 2: SCDynamicStore supplemental resolvers plus watchdog

- **Mechanics: [V] works** (§5.2). A DNS-only service with `SupplementalMatchDomains`,
  `ServerAddresses = [127.0.0.1]`, `ServerPort` and `InterfaceName = "*"` produces unscoped
  supplemental resolvers plus copies inside every interface-scoped set.
- **Against GP: weak.** It feeds the same `dns_config` as `/etc/resolver`, so:
  - **M1 (ServiceID-scoped questions):** structurally ignored, same as `/etc/resolver` (§2.1).
    Service-specific resolvers are built one per `ServiceIdentifier`, and duplicate IDs are skipped
    with an error log, so we cannot add domains to GP's service-specific resolver from a separate key.
  - **M2 (GP DNS proxy):** **[I, xnu]** a resolver at `127.0.0.1:<port>` should *not* be diverted
    (`net.necp.pass_loopback` defaults to pass-all), so this layer escapes GP's DNS proxy. Verify
    on hardware (§8).
  - It **does** fix M3 (interface-scoped questions) where `/etc/resolver` doesn't.
- **Verdict:** keep it as the **no-GP / clean-network mode** (the Apple-sanctioned path, with zero
  packet mangling) and as a belt-and-braces layer under pf. It will not fix GP Macs where M1 applies,
  which is our main suspect.
- Quinn (DTS) calls `/etc/resolver` "a compatibility measure, not the source of truth"
  (forum 742655). SCDynamicStore keys are equally unofficial API, though they are what Tailscale
  (`manager_darwin.go`, synthetic service with `SupplementalMatchDomains * ""`) and vpnc-script use.

### 3.3 Strategy 3: Take over the primary DNS (127.0.0.1) plus watchdog

- Requires editing GP's `State:/Network/Service/gpd.pan/DNS` (or whatever ID GP uses) or
  `State:/Network/Global/DNS`. **[R]** GP rewrites its key periodically, and people re-applied it
  hourly from cron.
- **Against M1:** works *only* if we rewrite the dict that carries GP's `ServiceIdentifier` (its
  `ServerAddresses` → 127.0.0.1), because that dict is the only source of the service-specific
  resolver. **[I]** That makes us a direct participant in GP's state machine.
- **Against M2:** loopback is not diverted to DNS proxies (**[I, xnu]**, see §2.2), so queries to
  127.0.0.1 would reach us.
- Needs port 53 (tools reading `/etc/resolv.conf`) and fights GP's own reconnect and DNS-registration
  logic. **[V]** The 6.3.3-h13 release notes show GP actively re-asserting macOS DNS server
  assignments, for example when switching portals.
- **Verdict:** last-resort fallback behind a flag. Never the default.

### 3.4 Strategy 4: `IP_BOUND_IF` for upstream sockets

- **[I]** GP's data path is a plain utun plus routing-table entries, not an NE packet tunnel (§1.1).
  A socket bound with `IP_BOUND_IF`/`IPV6_BOUND_IF` to `en0` uses the scoped routing table for `en0`
  and bypasses GP's default or 0/1 routes. This is the same mechanism macOS uses for interface-scoped
  traffic. `includeAllNetworks` does not apply because GP isn't an NE VPN.
- **Caveats:**
  - **[V]** GP's "No direct access to local network" option exists to stop exactly this kind of
    LAN access.
  - **[I]** GP's Enforcer content filter (`NEFilterPacketProvider`/`NEFilterDataProvider`) can drop
    traffic it sees leaving `en0` while connected.
  - If GP ever moved to an NE packet tunnel with `includeAllNetworks` or `enforceRoutes`, bound
    sockets would stop being an escape hatch. **[V]** `includeAllNetworks` routes everything through
    the tunnel "except traffic for designated system services" (DHCP, captive portal, …), and a DTS
    thread (744044) confirms an `IP_BOUND_IF` socket still went over utun with it set.
    `enforceRoutes` "supersedes the system routing table and scoping operations by apps"
    (macOS 11+). `excludeLocalNetworks` only matters with one of those on. **[I, xnu]** The bypass
    would need the private `com.apple.private.necp.drop_all_bypass` entitlement.
  - **[V]** Without those flags, interface binding wins. Quinn: forcing traffic over a specific
    interface is "perfectly feasible", and `OverridePrimary` "won't affect traffic that's been forced
    to run over a specific interface" (forum 122330).
- **Not needed for the reported case:** `dig @10.0.10.53` already works over the default (tunnel)
  route. Make `IP_BOUND_IF` a per-upstream option (`via = "en0"` or `"auto"`) for lab servers that are
  only on the LAN, not a default.

### 3.5 Strategy 5: Our own `NEDNSProxyProvider` system extension

- **Capture: [V]**
  - Apple's doc: each flow is "a socket opened by an app to UDP port 53 or TCP port 53".
  - mDNSResponder (`QuerierSupport.c`): "When a NetworkExtension DNS proxy is running, all Do53
    queries are diverted to the DNS proxy by the kernel". mDNSResponder even stops using DDR-discovered
    DoH/DoT "to avoid bypassing the NEDNSProxy".
  - mDNSResponder query sockets carry `SO_DELEGATED` (the app's pid or uuid) and a qname attribute.

  Like pf, this is **post-selection**, so it beats M1. The flow's `remoteEndpoint` is the server
  mDNSResponder chose. A proxy cannot decline flows; returning false drops them (DTS 665480/685379).
- **Coexistence with GP's DNS proxy: unresolved.**
  - Quinn (DTS, forum 725145, Feb 2023): "is it possible to run 2 DNS Proxy Providers at the same
    time? Yes … DNS flows created by the first proxy are seen by the second … no way to control the
    order." **[I]** If that holds, we would see either the app's original query or GP's re-sent
    query, and QNAME routing works either way.
  - Field logs show the opposite. When Cisco's proxy registered, `nesessionmanager` logged
    `Deregister DNS Proxy Session` and stopped the other with reason 9, and Matt Eaton (Apple) said
    he had "never tested with multiple NEDNSProxyProviders" (709756, 672688). DNSFilter's "only one
    DNS proxy" claim is vendor folklore, not an Apple statement.
  - Quinn also confirmed that a DNS proxy and an encrypted-DNS settings payload
    (`com.apple.dnsSettings.managed`) "are mutually exclusive. Enabling one disables the other."
    Corp MDM may push the latter.
- **Distribution: [V]** TN3134 lists DNS proxy on macOS as a **system extension, macOS 10.15+, not
  MDM- or supervision-only**. Entitlement: `com.apple.developer.networking.networkextension` =
  `dns-proxy-systemextension` (Developer ID). It needs user approval of the sysext *and* the
  configuration, or an MDM profile (System Extensions + DNSProxy payloads).
- **Verdict:** this is the **Apple-sanctioned long-term answer** (TN3165 points here), and it would
  also make us independent of pf breakage. But (a) it needs a Developer ID and entitlement plus MDM
  cooperation, and (b) whether two DNS proxies coexist with GP's is unknown and contradictory. Build
  a spike after pf ships, and test it against a GP Mac with split DNS on.
- Alternative NE shapes, for completeness:
  - `NETransparentProxyProvider` (macOS 11+) can *select* flows by rule (e.g. UDP/TCP 53) and return
    NO to let others pass. mitmproxy's local mode uses it since 10.2.
  - DTS once suggested it as the single provider instead of mixing app proxy and DNS proxy (728558).
    It "ignores NEDNSSettings".
  - **[I]** Coexistence with GP's own flow-divert providers is equally untested.

---

## 4. DIOCNATLOOK on macOS, and how sshuttle / mitmproxy used pf

### 4.1 The macOS struct (identical in xnu-10002 / 14.0, xnu-11215 / 15.0 and xnu-12377 / 26)

**[V]** `bsd/net/pfvar.h` L1839–1852 (xnu-12377.1.9):

```c
struct pfioc_natlook {
	struct pf_addr   saddr;      //  0  in
	struct pf_addr   daddr;      // 16  in
	struct pf_addr   rsaddr;     // 32  out
	struct pf_addr   rdaddr;     // 48  out  <- original destination for rdr
	union pf_state_xport sxport; // 64  in
	union pf_state_xport dxport; // 68  in
	union pf_state_xport rsxport;// 72  out
	union pf_state_xport rdxport;// 76  out  <- original dst port
	sa_family_t      af;         // 80  in  (u8: AF_INET=2, AF_INET6=30)
	u_int8_t         proto;      // 81  in  (IPPROTO_UDP=17 / TCP=6)
	u_int8_t         proto_variant; // 82 in (UDP: must be 1 = PF_EXTFILTER_APD, see below)
	u_int8_t         direction;  // 83  in  (PF_OUT = 2)
};                               // sizeof == 84
```

- `struct pf_addr` is a 16-byte union (`in_addr`/`in6_addr`/`u8[16]`/`u16[8]`/`u32[4]`), 4-byte
  aligned. IPv4 goes in the first 4 bytes and the rest must be zero.
- `union pf_state_xport { u_int16_t port; u_int16_t call_id; u_int32_t spi; }` is 4 bytes. Ports are
  in **network byte order** in `.port`.
- `enum { PF_INOUT, PF_IN, PF_OUT }`, so `PF_OUT = 2`. `PF_EXTFILTER_APD=1`, `AD=2`, `EI=3`.
- **`DIOCNATLOOK = _IOWR('D', 23, struct pfioc_natlook)` = `0xC0544417`.** This is checked by hand:
  IOC_INOUT `0xC0000000` | (84 ≪ 16) | ('D' ≪ 8) | 23.
- **Do not reuse FreeBSD or OpenBSD definitions.** They use four `u_int16_t` ports and have no
  `proto_variant` (FreeBSD is 76 bytes, giving 0xC04C4417; OpenBSD adds rdomains). That is the
  "Apple modified the data structures" pain mitmproxy cites. shadowsocks-rust's macOS bindgen asserts
  `size_of::<pfioc_natlook>() == 84`.
- Root only (`pfioctl` → EPERM otherwise). DIOCNATLOOK works on an `O_RDONLY` fd of `/dev/pf`.

### 4.2 Semantics (`pf_ioctl.c` `pfioctl_ioc_natlook`, L3691+; verified)

- Inputs: `af`, `proto`, `proto_variant`, `direction`, `saddr`/`sxport`, `daddr`/`dxport`.
- Outputs: `rsaddr`/`rsxport` and `rdaddr`/`rdxport`.
- Errors: `EINVAL` if proto is 0, either address is zero, or a TCP/UDP port is 0. `E2BIG` if more
  than one state matches. `ENOENT` if none matches.
- **Use `direction = PF_OUT`.** The kernel then builds `key.lan = daddr:dxport` and
  `key.ext_lan = saddr:sxport`, searches the lan/ext tree, and returns
  `rdaddr:rdxport = state_key->gwy`. For an inbound `rdr` state, `gwy` is the pre-translation
  destination. Apple's pf keeps the old four-host key (`lan`, `gwy`, `ext_lan`, `ext_gwy`); there
  are no `PF_EXT_GWY`/`PF_LAN_EXT` constants.
- What to fill in:
  - `saddr:sxport` = the client (`recvfrom` source, or `getpeername` for TCP).
  - `daddr:dxport` = our listener (`127.0.0.1:53535`).
  - Read the original destination back from `rdaddr:rdxport`.
- **UDP gotcha [V]:**
  - `pf_state_compare_lan_ext()` compares `proto_variant` **first** for UDP.
  - At state creation, a UDP key gets `proto_variant = rule->extfilter`, raised to at least
    `PF_EXTFILTER_APD` (1).
  - **So a zeroed struct returns `ENOENT` for UDP. Set `proto_variant = 1`.**
  - **[I]** If ENOENT persists, retry with 2 and 3, then fall back to a `DIOCGETSTATES` scan. That
    scan is what shadowsocks-rust does for macOS UDP: it matches `lan == our bind` and
    `ext_gwy == peer`, then returns `gwy`.
  - For TCP the field is ignored.
- Cache the lookup per `(peer addr, peer port)`. mDNSResponder keeps connected UDP sockets, so a
  peer tuple maps to one destination for the socket's life.
- **[I] Lookup-free alternative:** if natlook proves flaky, emit one `rdr` per known upstream server
  to a distinct local port (`… to 10.x.y.z port 53 -> 127.0.0.1 port 53600+i`) plus a catch-all port.
  The local port then encodes the original destination. The known servers come from
  `dns_configuration_copy()` plus GP's `State:/Network/Service/*/DNS`.

### 4.3 Rust FFI sketch [I]

```rust
#[repr(C, align(4))] #[derive(Copy, Clone)] pub struct PfAddr(pub [u8; 16]);
#[repr(C)] #[derive(Copy, Clone)] pub union PfStateXport { pub port: u16, pub call_id: u16, pub spi: u32 }
#[repr(C)] #[derive(Copy, Clone)]
pub struct PfiocNatlook {
    pub saddr: PfAddr, pub daddr: PfAddr, pub rsaddr: PfAddr, pub rdaddr: PfAddr,
    pub sxport: PfStateXport, pub dxport: PfStateXport, pub rsxport: PfStateXport, pub rdxport: PfStateXport,
    pub af: u8, pub proto: u8, pub proto_variant: u8, pub direction: u8,
}
const _: () = assert!(core::mem::size_of::<PfiocNatlook>() == 84);
pub const DIOCNATLOOK: libc::c_ulong = 0xC054_4417;
pub const DIOCSTARTREF: libc::c_ulong = 0x4008_4408; // -> u64 token
pub const DIOCSTOPREF:  libc::c_ulong = 0xC010_4409; // {u64 token_value; u64 refcount}
pub const PF_OUT: u8 = 2; pub const PF_EXTFILTER_APD: u8 = 1;
```

### 4.4 How others did it

- **sshuttle** (`sshuttle/methods/pf.py`, class `Darwin`) **[V]**:
  - Its ctypes struct matches the above, and DIOCNATLOOK is computed from `sizeof`.
  - `query_nat` uses `PF_OUT` with `saddr` = peer and `daddr` = its own sockname, and reads
    `rdaddr`/`rdxport.port`.
  - **It uses natlook for TCP only.** General UDP is refused ("UDP not supported by pf method").
  - **Its DNS mode never needs the original destination.** It only redirects queries to a known
    `<dns_servers>` table and ships them over SSH (`recv_udp` returns `dstip=None`).
  - Rule templates (Darwin inherits FreeBSD's):

    ```
    rdr pass on lo0 inet proto tcp from ! 127.0.0.1 to <subnet> -> 127.0.0.1 port <p>
    pass out quick route-to lo0 inet proto tcp to <subnet> keep state
    table <dns_servers> { … }
    rdr pass on lo0 inet proto udp to <dns_servers> port 53 -> 127.0.0.1 port <p>
    pass out quick route-to lo0 inet proto udp to <dns_servers> port 53 keep state
    ```

  - It has no `user`/`tag` self-exclusion; it only redirects listed destinations.
  - Anchors are `sshuttle-<port>` / `sshuttle6-<port>`, **not** under `com.apple`. References are
    appended to the main ruleset's tail with `DIOCCHANGERULE`, and rules are loaded with
    `pfctl -a … -f /dev/stdin`.
  - It enables with `pfctl -E` (parsing `Token :`), and on exit runs `pfctl -a … -F all` then
    `pfctl -X <token>`.
  - `quick` was added in PR #1253 (2026-09-22) because of WARP.
- **mitmproxy** transparent mode (`mitmproxy/platform/osx.py` + `pf.py`, still on main) **[V]**:
  - It **parses `sudo -n pfctl -s state`** instead of calling DIOCNATLOOK, because Apple's struct
    changes made the ioctl painful.
  - Its docs use `pass out route-to (lo0 127.0.0.1) proto tcp … user { != nobody }` to exclude the
    proxy by uid.
  - Since 10.2 (2024-01) its macOS "local" mode is a `NETransparentProxyProvider` system extension
    (`mitmproxy_rs/mitmproxy-macos`) handling TCP and UDP flows.
- **Go** (go-shadowsocks2 `pfutil/pf_darwin.go`, mihomo `listener/redir/tcp_darwin.go`): raw 84-byte
  struct, `PF_OUT`, read-only `/dev/pf`, TCP only.
- **Rust** shadowsocks-rust (`redir/sys/unix/bsd_pf.rs`) uses natlook for TCP and the
  `DIOCGETSTATES` scan for UDP on macOS. Mullvad's `pfctl` crate has bindings for
  `pf_addr`/`pf_state_xport` but no natlook, and enables pf with plain `DIOCSTART`, not refcounted.

---

## 5. Gotchas for a root launchd daemon (port 53, SCDynamicStore)

### 5.0 Reading the resolver config programmatically

- **[V]** `dns_configuration_copy()` / `dns_configuration_free()` are exported by libSystem. The
  header `dnsinfo.h` is not in the public SDK; Chromium vendors a copy at
  `third_party/apple_apsl/dnsinfo.h`. Change notification is the notify(3) key
  `com.apple.system.SystemConfiguration.dns_configuration` (configd `dnsinfo_copy.c`). This is the
  same structure `scutil --dns` prints, including flags, `if_index`, `service_identifier`, `port` and
  `reach`, so `doctor` and the watchdog should use it instead of scraping text.

### 5.1 Listening socket

- **[R]** mDNSResponder normally does **not** hold port 53. It uses 5353 for mDNS and talks to
  unicast servers from ephemeral ports. **But when Internet Sharing is active, mDNSResponder binds
  `*:53` (UDP and TCP)** to serve shared clients. Internet Sharing is used under the hood by
  Multipass, by some VM tools' shared or NAT networking, and by the macOS sharing panel. Multipass docs
  show `mDNSRespo … UDP *:53` and list Cisco Umbrella, dnscrypt-proxy, cloudflared and dnsmasq as
  `localhost:53` squatters that break it. A gist commenter moved CoreDNS to port 5300 for exactly this
  reason.
- **[V]** Low ports: since macOS 10.14, unprivileged processes can bind ports below 1024 on the
  wildcard address, **but binding `127.0.0.1:<low port>` fails with `EACCES` for non-root** (Quinn,
  DTS, tested on 14.6.1, same result for port 53). Our daemon is root, so this only matters if we ever
  drop privileges or move into an NE appex.
- **Recommendation:**
  - **Do not listen on 53 at all for the pf strategy.** `rdr` can point at any port, e.g.
    `127.0.0.1:53535`. That avoids every collision above.
  - For the SCDynamicStore strategy, `ServerPort` is honored. **[V]** configd's
    `dns-configuration.c` reads `kSCPropNetDNSServerPort` into `dns_resolver_t.port`, and
    `/etc/resolver` files accept `port N` (and `nameserver 127.0.0.1.N`) per `dnsinfo_flatfile.c`. So
    supplemental resolvers can also target a high port.
  - Only strategy 3 (become the *primary* resolver) needs port 53, because tools that read
    `/etc/resolv.conf` (`dig`, `host`, `nslookup`, static Go and Rust resolvers) assume 53.
  - Bind each needed address explicitly (`127.0.0.1`, `::1`) rather than `0.0.0.0`.
  - Run `lsof -nP -iUDP:<port> -iTCP:<port>` in `doctor`.
- **[I]** Bind upstream sockets to an explicit source-port range **below the ephemeral range**. macOS
  defaults are `net.inet.ip.portrange.first=49152` and `hilast=65535`, so a range such as 30000–30999
  can never collide with kernel-assigned ephemeral ports. pf can then exclude us with
  `from any port 30000:30999`.

### 5.2 Writing SCDynamicStore from a daemon

- **[V]** Any `State:/Network/Service/<anything>/DNS` dict with `SupplementalMatchDomains` and
  `ServerAddresses` becomes supplemental resolvers. configd's `add_supplemental()` expands one
  resolver per match domain, takes `SupplementalMatchOrders[i]` as `search_order` (or a default), and
  **drops the whole dict if `SupplementalMatchOrders` is present with a different length** than the
  domains array. An empty-string match domain removes `DomainName`, which produces a "match everything"
  supplemental resolver. That is how VPNs claim all DNS.
- **[V]** **No IPv4 or IPv6 entity is required.** `ip_plugin.c` handles "there is no IPv4 nor IPv6,
  only supplemental or service-specific DNS" by keeping the supplemental keys. For such
  supplemental-only services it copies `InterfaceName` from the State dict, and
  **`InterfaceName = "*"`** is honored.
- **[V]** **This is a real difference from `/etc/resolver`.** `add_supplemental_resolvers()` is also
  called for each *interface-scoped* resolver set. It only includes supplemental configs that have no
  IPv4/IPv6 entity **and** whose `InterfaceName` is `"*"` or that interface. `/etc/resolver` files
  (`_dnsinfo_flatfile_add_resolvers`) are appended **unscoped only**, unless the file says
  `interface X` or `flags scoped`. So **a DNS-only service with `InterfaceName "*"` covers
  interface-scoped queries, and `/etc/resolver` does not.** Neither covers **ServiceID-scoped (VPN)**
  queries: `add_service_specific_resolvers()` never merges supplemental domains (§2).
- Recipe (scutil syntax; the daemon should use the `SCDynamicStore` API directly):

  ```
  d.init
  d.add ServerAddresses * 127.0.0.1
  d.add ServerPort # 53535
  d.add SupplementalMatchDomains * lab.example staging.example
  d.add SupplementalMatchOrders # 1 1          # optional; must match length
  d.add InterfaceName "*"
  set State:/Network/Service/com.itsalwaysdns/DNS
  ```

  (scutil's `d.add key # n` creates a CFNumber, and `* a b` creates an array. **[I]** A bare `*`
  value collides with the array marker, which is one more reason the daemon should set
  `InterfaceName = "*"` through the API rather than the CLI.)
- **[V]** Prefer **`SCDynamicStoreAddTemporaryValue`** over `SCDynamicStoreSetValue`. Apple docs: it
  adds the key "if no such key already exists" (returns FALSE otherwise), and "unless the key is
  updated by another session, the key-value pair … is removed automatically when the session is
  closed". A crash or kill therefore does not leave a dangling resolver pointing at a dead
  `127.0.0.1` port. To change it, remove and re-add from the same session. Writing to `State:`
  requires root. **[I]** Don't do our writes through the `scutil` CLI: each `scutil` run is its own
  session, and its `set` is persistent.
- Watchdog: register `SCDynamicStoreSetNotificationKeys` on `State:/Network/Global/DNS`,
  `State:/Network/Service/.*/DNS` (pattern) and our own key. Re-assert when our key disappears. Also
  verify the effective result through `dns_configuration_copy()` (§5.0) rather than scraping
  `scutil --dns`. **[I]** configd recomputes asynchronously, so expect a short lag between our write
  and the new `dns_config`. mDNSResponder reloads on the notify key above.
- **[R]** Editing **GP's own** key works until GP rewrites it, which has been observed as periodic.
  It also races GP's reconnect logic. Treat it as a last-resort fallback.

---

## 6. Recommendation and `doctor` design

### 6.1 Strategy stack

| Situation (from `doctor`) | Default | Also on | Notes |
|---|---|---|---|
| No GP, or GP disconnected | **S2** (SCDynamicStore supplemental → 127.0.0.1:53535, `InterfaceName "*"`) | — | Apple-native, no packet mangling. Enable S1 only if the user opts in. |
| GP connected, no sysext / legacy kext (unscoped questions) | **S2** | S1 | S2 likely suffices. Keep S1 ready. |
| **GP connected with sysext providers (app-proxy / DNS proxy): the reported case** | **S1 (pf)** | S2 | pf catches whatever finally leaves for port 53. S2 also catches unscoped and interface-scoped questions directly via loopback. |
| pf unusable (`set skip on lo0`, pf repeatedly disabled, anchor not evaluated, GP re-emits in-process) | S3 behind a flag (rewrite GP's ServiceID DNS dict to 127.0.0.1 + watchdog) | S2 | Warn loudly. Push for S5 or the Prisma fix. |
| Lab server reachable only via LAN | any of the above, with **S4** per upstream (`IP_BOUND_IF`) | | Blocked if GP "No direct access to local network" or Enforcer drops it. |
| Roadmap | **S5** `NEDNSProxyProvider` sysext | | Apple-sanctioned (TN3165). Coexistence with GP's DNS proxy must be proven first. |

Always, regardless of strategy:
- QNAME-based routing. Forward unmatched queries to the original destination (DIOCNATLOOK), or for
  S2/S3 to the servers we displaced.
- Answer `_dns.resolver.arpa` with NODATA (DDR).
- Upstream sockets bound to source ports 30000–30999.
- No listener on :53 except under S3.
- Fail-safe guardian (§3.1).
- Ask IT, in parallel, to add the lab zones to **Prisma Access "Resolve Internal Domains"** (§1.2).
  That fixes it for every OS with no client code.

### 6.2 `doctor`: what to collect and how to classify

Run as root, time-box each command, redact nothing private beyond hostnames the user configured.

**Identity and versions**
- `sw_vers`, `uname -m`, `sysctl kern.osversion`.
- GP version: `defaults read /Applications/GlobalProtect.app/Contents/Info.plist CFBundleShortVersionString`.
- Is the GP daemon running: `pgrep -lf PanGPS`, `pgrep -lf PanGPA`.

**GP mode (kext / sysext / which providers)**
- `systemextensionsctl list`: look for `PXPZ95SK77 com.paloaltonetworks.GlobalProtect.client.extension`
  and its state (`[activated enabled]` vs `waiting for user`). Note this lists extensions, not which
  providers are enabled.
- `kmutil showloaded 2>/dev/null | grep -i paloalto`: a legacy `pangpd` kext means legacy mode.
- `scutil --nc list` (look for `[VPN:com.paloaltonetworks.GlobalProtect.client]` entries, usually the
  app-proxy configs; DNS proxies and content filters are not listed here), then
  `scutil --nc show <uuid>`.
- `plutil -p /Library/Preferences/com.apple.networkextension.plist`. This is an NSKeyedArchiver blob,
  not API; use it for evidence only. Grep for `globalprotect-spdns-uuid`, `globalprotect-spapp-uuid`,
  `globalprotect-spdomain-uuid`, `DNSProxy`, `ContentFilter`, `includeAllNetworks`, `enforceRoutes`.
- `profiles show -type configuration` (or `profiles -P -o stdout`) for MDM payload types:
  `com.apple.dnsProxy.managed`, `com.apple.vpn.managed.applayer`, `com.apple.webcontent-filter`,
  **`com.apple.dnsSettings.managed`** (encrypted DNS), and system-extension policies.
- `log show --last 10m --predicate 'subsystem == "com.apple.networkextension"' | grep -E "NESMDNSProxySession|AppProxy|Filter"`.

**Resolver state**
- `scutil --dns`, or better `dns_configuration_copy()`. Record:
  - whether a **"for service-specific queries"** section exists and whose servers it holds;
  - scoped entries for `utunN`;
  - our own supplementals and the `/etc/resolver` entries (flags and reach).
- `scutil <<< 'list State:/Network/Service/[^/]+/DNS'` plus `show` of each. Look for `gpd.pan` /
  GP-ish IDs, `ServiceIdentifier`, `SupplementalMatchDomains` with `""`.
- Also `show State:/Network/Global/DNS` and `show State:/Network/Global/IPv4` (`PrimaryService`,
  `PrimaryInterface`).
- `ls -l /etc/resolver/ && head -50 /etc/resolver/*`. Check `cat /etc/resolv.conf` and
  `scutil --proxy`.
- Flag lab domains under non-IANA TLDs (macOS 26 regression, M6).

**Routing**
- `netstat -rn -f inet`, `netstat -rn -f inet6`.
- `route -n get default`, and `route -n get <each lab DNS server>` plus `route -n get <GP DNS server>`.
- `ifconfig` (utun addresses), `sysctl net.inet.ip.portrange.first net.inet.ip.portrange.hifirst`.

**pf**
- `pfctl -s info` (Enabled?), `pfctl -s References` (tokens; spot our stale ones).
- `pfctl -sr` must contain `anchor "com.apple/*"`, and `pfctl -sn` must contain
  `rdr-anchor "com.apple/*"`.
- `pfctl -s Interfaces -i lo0 -v` must **not** show `skip`.
- `pfctl -a com.apple/itsalwaysdns -sr` and `-sn`.
- `pfctl -s Anchors -v`: look for `com.apple.internet-sharing`, `com.cloudflare.warp_svc` and other
  third-party anchors.
- `pfctl -ss | grep -E '[:.]53 '`.

**Ports**
- `lsof -nP -iUDP:53 -iTCP:53 -iUDP:53535 -iTCP:53535`.
- Internet Sharing: `defaults read /Library/Preferences/SystemConfiguration/com.apple.nat`.

**Active probes (the decisive part)**, for one configured lab name `N` and its upstream `U`:
1. **Reachability**: resolve `N` against `U` from our own reserved-port upstream socket, the same
   path as production.
2. **System path**: `dscacheutil -q host -a name N` and `dns-sd -G v4 N` (dns-sd never exits on its
   own, so kill it after about 3 s). Capture this at the same time:
   - `log stream --style compact --predicate 'process == "mDNSResponder" AND (eventMessage CONTAINS "GetServerForQuestion" OR eventMessage CONTAINS "service ID" OR eventMessage CONTAINS "scoped ifindex" OR eventMessage CONTAINS "NEDNSProxy")'`.
     The `Scope <if>:<id>:<ServiceID>` field is public even when addresses are redacted.
   - `tcpdump -n -i pktap,all -k NP 'port 53'`. Apple's pktap metadata shows *which process*
     (mDNSResponder vs GP's extension) emitted each DNS packet, and on which interface.
3. **Interception path** (if S1 is loaded): our daemon's counters for `N`. Did the query arrive? What
   original destination did DIOCNATLOOK report? Which source process did pktap attribute it to?

**Classification (print one line, plus details)**
- `CLEAN`: no GP.
- `GP_LEGACY`: GP present, either in kext mode or with its sysext not active; questions unscoped.
- `GP_SCOPED`: ServiceID ≠ -1 in the logs and/or a service-specific resolver section exists → S1 needed.
- `GP_DNSPROXY`: the NE log shows a DNS proxy session, or pktap shows port-53 packets from GP's
  extension.
- `PF_BLOCKED`: skip on lo0, anchor not evaluated, pf disabled, or a conflicting quick anchor.
- `GP_INPROCESS`: GP-scoped, but no port-53 packet ever reaches pf for `N`. pf cannot work here;
  recommend S3 flag, S5, or the Prisma fix.
- `ENCRYPTED_DNS`: a `dnsSettings.managed` profile, a resolver-config UUID, or Private Relay seen.
- `TLD_REGRESSION`: macOS ≥ 26 and a lab zone under a non-IANA TLD.

---

## 7. Where the facts contradict or refine our current plan

1. **Strategy 2 will probably not fix the reported Macs.** `/etc/resolver` and SCDynamicStore
   supplementals land in the same unscoped `dns_config` list. mDNSResponder never consults that list
   for ServiceID-scoped questions (`DNSServerMatch`), and those are what GP's app-proxy split-tunnel
   provider produces. Watchdogs can't fix a scoping rule. Keep S2, but as the clean-network default,
   not as GP plan B.
2. **"`dig @10.0.10.53` works" is not evidence about the failing path.** dig bypasses mDNSResponder.
   It is also **not** proof that no DNS proxy is active: NE DNS proxies divert dig's port-53 socket
   too. Use `dscacheutil` or `dns-sd` plus mDNSResponder logs.
3. **sshuttle doesn't do what we plan for DNS.** It never uses DIOCNATLOOK for UDP. It redirects
   only to a known `<dns_servers>` table and ships the query over SSH. We know of no project that
   does UDP natlook on macOS. shadowsocks-rust scans `DIOCGETSTATES` instead. If we use natlook for
   UDP, **`proto_variant` must be 1, or we get ENOENT**, and the FreeBSD/OpenBSD struct layouts are
   wrong for macOS (84 bytes, `0xC0544417`).
4. **sshuttle doesn't use `com.apple/*`.** It appends its own anchors to the main ruleset. Our
   `com.apple/itsalwaysdns` choice is *better* (it survives `pfctl -f /etc/pf.conf`), but it runs
   after Apple's anchors and is still classed as custom rules. **All our rules need `quick`**: WARP and
   Internet Sharing anchors have broken non-quick route-to rules in 2026.
5. **Apple says pf is not API (TN3165)** and points DNS interception at `NEDNSProxyProvider`. That
   argues for moving S5 up from "probably later" to "next after pf ships".
6. **pf cannot see anything an NE proxy has taken over.** If GP's providers forward DNS inside their
   own tunnel code rather than through kernel sockets, pf sees nothing and S1 fails on those Macs.
   This is the single biggest unknown; test it first (§8, test 1).
7. **`includeAllNetworks`/`enforceRoutes` are probably irrelevant.** GP's data path appears not to be
   an NE packet tunnel. `IP_BOUND_IF` should work, subject to GP's LAN-access setting and Enforcer
   filter.
8. **"Only one DNS proxy" is not an Apple rule.** Quinn says two can run (order uncontrolled), but
   field logs show deregistration. It is unknown for GP + us, so S5 needs a hardware test before we
   commit.
9. **Don't listen on 127.0.0.1:53.** Internet Sharing makes mDNSResponder bind `*:53`. Use a high
   port with pf `rdr` and SCDynamicStore `ServerPort`.
10. **The pf refcount is fragile.** Anyone's `pfctl -d` kills all tokens, and crashed holders leak
    them. The watchdog must re-enable pf and re-take a token, not just re-load the anchor.
11. **New failure mode:** a dead daemon with rdr rules loaded black-holes *all* DNS. A guardian
    process and a panic command are mandatory.

---

## 8. Experiments to run on a real GP Mac

Run in this order on one failing Apple-silicon Mac (GP connected, full tunnel). Each test is a few
minutes.

1. **Does a port-53 packet for a lab name ever reach IP output, and from which process?**
   Run `tcpdump -n -i pktap,all -k NP 'port 53'` while running `dscacheutil -q host -a name x.lab.example`.
   - Packets from `mDNSResponder` on `utunN` to GP's DNS: S1 works directly.
   - Packets from GP's extension process: S1 works on GP's re-sent queries.
   - Nothing on any interface: GP handles it in-process, and S1 is dead on this Mac.
2. **Scoping:** the mDNSResponder `GetServerForQuestion` / `service ID is set` log lines for the same
   lookup. A ServiceID other than -1 confirms M1.
3. **pf mechanics:** load the §3.1 rules with a trivial UDP echo listener on 127.0.0.1:53535. Confirm
   that `pfctl -ss` shows the rdr state and that DIOCNATLOOK with `proto_variant=1` returns GP's DNS
   IP:53. Repeat for TCP (`dig +tcp`) and IPv6.
4. **Loopback escape:** add the S2 supplemental (127.0.0.1:53535, `InterfaceName "*"`) and check
   whether an *unscoped* lookup reaches us directly even with GP's DNS proxy active. This tests the
   `necp_pass_loopback` inference.
5. **Survival:** with rules loaded, toggle GP off and on, switch Wi-Fi, sleep and wake, enable and
   disable Internet Sharing, run `pfctl -f /etc/pf.conf` and `pfctl -d`. Check that the watchdog
   restores everything and that DNS never black-holes.
6. **Old Intel Mac comparison:** run `systemextensionsctl list`, `scutil --dns` (look for a
   service-specific section) and `scutil --nc list`. This confirms or refutes the "sysext not
   approved, unscoped questions" explanation.
7. (Later, S5 spike) Install a minimal logging `NEDNSProxyProvider` next to GP's and watch
   `nesessionmanager` for `Deregister DNS Proxy Session`.

---

## Sources

**Palo Alto Networks**
- GP macOS install (kext → utun, sysext opt-in): https://docs.paloaltonetworks.com/globalprotect/6-3/globalprotect-app-user-guide/globalprotect-app-for-mac/download-and-install-the-globalprotect-app-for-mac
- Single Jamf configuration profile (content filter / DNS proxy / App-proxy payloads): https://docs.paloaltonetworks.com/globalprotect/administration/globalprotect-apps/deploy-the-globalprotect-app-on-mobiles/manage-the-globalprotect-app-using-jamf/manage-the-globalprotect-app-for-macos-using-jamf-pro/create-a-single-configuration-profile-for-the-globalprotect-app-for-macos
- Enable system extensions via Jamf: https://docs.paloaltonetworks.com/globalprotect/administration/globalprotect-apps/deploy-the-globalprotect-app-on-mobiles/manage-the-globalprotect-app-using-jamf/manage-the-globalprotect-app-for-macos-using-jamf-pro/enable-system-and-network-extentions-on-macos-endpoints-using-jamf-pro/enable-system-extensions-on-macos-endpoints-using-jamf-pro
- Split DNS: https://docs.paloaltonetworks.com/globalprotect/administration/globalprotect-gateways/split-tunnel-traffic-on-globalprotect-gateways/split-dns
- Split DNS on Windows and macOS: https://docs.paloaltonetworks.com/content/techdocs/en_US/globalprotect/administration/globalprotect-gateways/split-tunnel-traffic-on-globalprotect-gateways/split-dns/configure-split-dns-for-globalprotect-app-on-windows-and-macos-endpoints.html
- GP 6.2.8-h9 addressed issues (GPC-25121, DNS proxy NE): https://docs.paloaltonetworks.com/globalprotect/release-notes/6-2/globalprotect-addressed-issues/globalprotect-app-6-2-8-h9-windows-and-macos-addressed-issues
- GP 6.1 addressed issues (GPC-18907): https://docs.paloaltonetworks.com/globalprotect/release-notes/6-1/globalprotect-addressed-issues
- GP 6.3.3-h13 (macOS DNS on portal switch, PanGPS crash on 26): https://docs.paloaltonetworks.com/globalprotect/release-notes/6-3/globalprotect-addressed-issues/globalprotect-6-3-3-h13-windows-and-macos-addressed-issues
- Prisma Access DNS / Internal Domain List: https://docs.paloaltonetworks.com/content/techdocs/en_US/prisma-access/administration/prisma-access-setup/dns-for-prisma-access.html and https://origin-docs.paloaltonetworks.com/prisma-access/administration/prisma-access-setup/dns-for-prisma-access/dns-for-prisma-access-cloud-management
- Disable direct access to local network: https://docs.paloaltonetworks.com/prisma-access/administration/prisma-access-advanced-deployments/mobile-user-globalprotect-advanced-deployments/sinkhole-ipv6-traffic-from-mobile-users/configure-globalprotect-to-disable-direct-access-to-the-local-network
- Log locations (PanGPS.log / PanGPA.log): https://live.paloaltonetworks.com/t5/Learning-Articles/Where-is-the-GlobalProtect-Log-File-Located/ta-p/56635

**Community and third party**
- GP overriding DNS, `gpd.pan` key, cron workaround: https://rakhesh.com/powershell/vpn-client-over-riding-dns-on-macos/
- Tailscale + GP, `ServiceIdentifier` / `""` match domain: https://github.com/tailscale/tailscale/issues/9243
- DNSFilter vs GP on macOS: https://help.dnsfilter.com/hc/en-us/articles/41503031934483 , https://help.dnsfilter.com/hc/en-us/community/posts/47965387033235
- Apple forum, GP shown Disconnected in `scutil --nc list`: https://developer.apple.com/forums/thread/684707
- macOS 26 `/etc/resolver` private-TLD regression: https://gist.github.com/adamamyl/81b78eced40feae50eae7c4f3bec1f5a
- Multipass on Internet Sharing / mDNSResponder `*:53`: https://canonical.com/multipass/docs/latest/how-to-guides/troubleshoot/troubleshoot-networking/

**Apple: docs, DTS and WWDC**
- TN3165 Packet Filter is not API: https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api
- TN3134 NE provider deployment: https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment
- NEDNSProxyProvider: https://developer.apple.com/documentation/networkextension/nednsproxyprovider
- NE entitlement values: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension
- NEDNSSettings.matchDomains: https://developer.apple.com/documentation/networkextension/nednssettings/matchdomains
- includeAllNetworks / enforceRoutes / excludeLocalNetworks: https://developer.apple.com/documentation/networkextension/nevpnprotocol/includeallnetworks , …/enforceroutes , …/excludelocalnetworks
- Forum threads:
  - 665480, DNS proxy cannot decline flows: https://developer.apple.com/forums/thread/665480
  - 685379: https://developer.apple.com/forums/thread/685379
  - 725145, two DNS proxies, and DNS proxy vs dnsSettings: https://developer.apple.com/forums/thread/725145
  - 709756 / 672688, proxy deregistration: https://developer.apple.com/forums/thread/709756 , https://developer.apple.com/forums/thread/672688
  - 728558, app proxy + DNS settings, "blocked by policy": https://developer.apple.com/forums/thread/728558
  - 742655, resolver files are a compatibility measure: https://developer.apple.com/forums/thread/742655
  - 744044, IP_BOUND_IF vs includeAllNetworks: https://developer.apple.com/forums/thread/744044
  - 122330, interface binding: https://developer.apple.com/forums/thread/122330
  - 764797, 127.0.0.1 low-port EACCES: https://developer.apple.com/forums/thread/764797
  - 801410, VPN split DNS: https://developer.apple.com/forums/thread/801410
  - 772657, DNS proxy and dig: https://developer.apple.com/forums/thread/772657
  - 716624: https://developer.apple.com/forums/thread/716624
- SCDynamicStoreAddTemporaryValue: https://developer.apple.com/documentation/systemconfiguration/scdynamicstoreaddtemporaryvalue(_:_:_:)
- WWDC22 10079 (DDR, DNSSEC): https://developer.apple.com/videos/play/wwdc2022/10079/ and RFC 9462: https://www.rfc-editor.org/rfc/rfc9462.html
- Apple Platform Security, kexts on Apple silicon: https://support.apple.com/guide/security/sec8e454101b/web

**Apple open source (read directly)**
- configd `Plugins/IPMonitor/dns-configuration.c`: `add_supplemental`, `add_supplemental_resolvers`, `add_service_specific_resolvers`, the flatfile append, `kSCPropNetDNSServerPort`.
  https://github.com/apple-oss-distributions/configd/blob/main/Plugins/IPMonitor/dns-configuration.c
- configd `Plugins/IPMonitor/ip_plugin.c`: supplemental-only services, `InterfaceName "*"`.
  https://github.com/apple-oss-distributions/configd/blob/main/Plugins/IPMonitor/ip_plugin.c
- configd `dnsinfo/dnsinfo_flatfile.c` (`port`, `interface`, `flags scoped`) and `dnsinfo/dnsinfo_copy.c` (notify key).
  https://github.com/apple-oss-distributions/configd/tree/main/dnsinfo
- mDNSResponder `mDNSCore/mDNS.c`: `DNSServerMatch`, `GetBestServer`, `GetServerForQuestion`, `InitCommonState`.
  https://github.com/apple-oss-distributions/mDNSResponder/blob/main/mDNSCore/mDNS.c
- mDNSResponder 2600.140.3 `mDNSMacOSX/uDNSPathEvaluation.c` (ServiceID from the flow-divert unit), `QuerierSupport.c` (DNS proxy diversion), `mDNSMacOSX.c` (`SO_DELEGATED`).
  https://github.com/apple-oss-distributions/mDNSResponder/tree/mDNSResponder-2600.140.3/mDNSMacOSX
- xnu-12377.1.9:
  - `bsd/net/pfvar.h` (`pfioc_natlook`, ioctls)
  - `bsd/net/pf_ioctl.c` (`pfioctl_ioc_natlook`, STARTREF/STOPREF, `pf_af_hook`)
  - `bsd/net/pf.c` (`pf_state_compare_lan_ext`, UDP `proto_variant`, `pf_route`, skip)
  - `bsd/netinet/ip_output.c` (pf hook placement)
  - `bsd/netinet/flow_divert.c` (protosw swap)
  - `bsd/net/necp.c` (`pass_loopback`)

  https://github.com/apple-oss-distributions/xnu/tree/xnu-12377.1.9/bsd

**Prior art**
- sshuttle pf method: https://github.com/sshuttle/sshuttle/blob/master/sshuttle/methods/pf.py
- sshuttle issues and PRs:
  - #975 (Sequoia/Tahoe, internet-sharing anchor): https://github.com/sshuttle/sshuttle/issues/975
  - #1036 (WARP): https://github.com/sshuttle/sshuttle/issues/1036
  - PR #1253: https://github.com/sshuttle/sshuttle/pull/1253
  - #864 (WireGuard): https://github.com/sshuttle/sshuttle/issues/864
  - #1015 (Zscaler): https://github.com/sshuttle/sshuttle/issues/1015
- mitmproxy: https://github.com/mitmproxy/mitmproxy/blob/main/mitmproxy/platform/osx.py , https://docs.mitmproxy.org/stable/howto/transparent/ , https://github.com/mitmproxy/mitmproxy_rs/tree/main/mitmproxy-macos
- shadowsocks-rust (natlook TCP, DIOCGETSTATES UDP, 84-byte assert): https://github.com/shadowsocks/shadowsocks-rust/blob/master/crates/shadowsocks-service/src/local/redir/sys/unix/bsd_pf.rs
- go-shadowsocks2 pfutil: https://github.com/shadowsocks/go-shadowsocks2/blob/master/pfutil/pf_darwin.go
- Tailscale macOS DNS manager: https://github.com/tailscale/tailscale/blob/main/net/dns/manager_darwin.go
