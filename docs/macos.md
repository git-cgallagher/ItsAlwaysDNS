# ItsAlwaysDNS on macOS (and GlobalProtect)

## Why `/etc/resolver` stops working with GlobalProtect
On current Macs, GlobalProtect's system extension installs split-tunnel providers. When they are active, mDNSResponder scopes lookups to the VPN's DNS service, and per-domain resolvers (`/etc/resolver/<domain>`, or supplemental entries in the system DNS configuration) are never consulted for those lookups. Older Intel installs often never approved the system extension, which is why `/etc/resolver` still works there. `dig @10.0.10.53 …` working proves nothing about this path: `dig` bypasses mDNSResponder. Details and sources: [research/macos-globalprotect-dns.md](research/macos-globalprotect-dns.md).

ItsAlwaysDNS doesn't depend on the resolver choosing correctly. In `auto` mode it layers two mechanisms:

| Layer | What it does | Handles |
|---|---|---|
| **pf** | Redirects every outbound port-53 packet (any interface, any server) to the daemon on `127.0.0.1:53535`. The daemon routes by name. Anything that matches no rule goes to the packet's original destination, recovered from pf, so nothing else changes. | GlobalProtect-scoped lookups and anything else that ends up as a DNS packet |
| **supplemental** | Publishes the routed domains as supplemental resolvers pointing at the daemon. The entry is temporary: macOS removes it if the daemon exits. | Normal (unscoped) lookups, without packet mangling |

### Safety
- If the daemon dies with pf rules loaded, a **guardian** child process removes them immediately, and launchd restarts the daemon.
- The daemon re-checks its layers every 5 seconds. If something flushed pf or disabled it, the rules and pf are restored.
- **Never** edits `/etc/pf.conf`. Rules live in the `com.apple/itsalwaysdns` anchor, which the stock pf.conf already evaluates.
- `sudo itsalwaysdns panic` removes every redirection by hand and leaves a marker that keeps a running daemon paused until `itsalwaysdns resume` (or `install`). Before this marker existed, the watchdog re-applied pf within 5 seconds of a `panic`.
- **Hijack guard.** Before applying pf, and on every self-test interval, the daemon sends a query to `198.51.100.7:53`, a documentation address where no DNS server exists. If anything answers, a program on the Mac (GlobalProtect's DNS proxy with Prisma Access, for example) intercepts *every* port-53 flow, including the daemon's own upstream queries. pf would then loop, so the daemon suspends pf and warns.
- **Fail-open.** If the self-test fails 3 times in a row while pf is on, pf is suspended (1 minute, doubling up to 32 minutes) and DNS goes to the system's resolver.
- **Loop cap.** At most 8 identical and 512 total upstream queries can be outstanding; extra ones get SERVFAIL instead of exhausting file descriptors.
- **Pause** (menu bar or `itsalwaysdns pause 15`) removes interception and sends all DNS to the system resolver, for example while logging in to a captive portal.
- Encrypted-DNS discovery queries (`_dns.resolver.arpa`) get an empty answer, so macOS can't silently switch to DNS-over-HTTPS and skip the routing.

## Install
```bash
bash scripts/build-macos.sh
sudo dist/ItsAlwaysDNS/itsalwaysdns install
```
macOS will show a "Background Items Added" notice for the LaunchDaemon and the menu bar agent. If you copied the binaries from another Mac or a download, `install` removes the quarantine attribute. If Gatekeeper still objects, run `xattr -dr com.apple.quarantine dist/ItsAlwaysDNS`.

Files:

| Path | Contents |
|---|---|
| `/Library/Application Support/ItsAlwaysDNS/config.toml` | Configuration (root-owned; edit with sudo, or in the dashboard with the token from `sudo itsalwaysdns admin-token`) |
| `/Library/Application Support/ItsAlwaysDNS/bin/` | Binaries (`/usr/local/bin/itsalwaysdns` is a symlink) |
| `/Library/LaunchDaemons/com.itsalwaysdns.daemon.plist` | Daemon (root) |
| `/Library/LaunchAgents/com.itsalwaysdns.tray.plist` | Menu bar app (each user, at login) |
| `/Library/Logs/ItsAlwaysDNS/daemon.log` | Daemon log (also `guardian.log`) |
| `http://127.0.0.1:5380/` | Dashboard |

## Check that it works
1. **Menu bar icon:**

   | Color | Meaning |
   |---|---|
   | Green | Routing |
   | Amber | A server is degraded, or there's a warning |
   | Red | A server is down, or the self-test is failing |
   | Blue | Paused |
   | Grey | Daemon not running |

   Each server has a submenu showing **Reachable** and **Resolves**, plus latency, last check and **Check now**.
2. `itsalwaysdns status`: the `self-test` line must say *passed*. The daemon resolves a unique canary name through the normal macOS resolver every 30 seconds; it can only answer if interception works end to end.
3. `itsalwaysdns query db.lab.example`: shows which rule and server answered.
4. Use the system path the way apps do: `dscacheutil -q host -a name db.lab.example`. Don't use `dig`, which bypasses mDNSResponder.

## If something is wrong: `sudo itsalwaysdns doctor`
`doctor` prints a classification line, findings with fixes, and with `-v` the raw command output. It also captures packets for a few seconds while resolving a fresh lab name, to show which process and interface carried the lookup.

| Classification | Meaning | What to do |
|---|---|---|
| `CLEAN` / `GP_LEGACY` | No GlobalProtect, or GlobalProtect in legacy mode | `auto` works. `supplemental` alone also works. |
| `GP_SCOPED` | GlobalProtect scopes lookups to its own resolver | `auto` or `pf` mode is required. |
| `GP_DNSPROXY` | GlobalProtect re-sends DNS from its own process | pf still catches the re-sent packets. Keep `auto`. |
| `PF_BLOCKED` | pf can't redirect (`set skip on lo0`, anchors not evaluated, conflicting anchors) | Fix the reported item, or try `mode = "override"` (experimental). |
| `DNS_HIJACK` | A query to `198.51.100.7:53` (where no server exists) was answered: something intercepts **every** port-53 flow on the Mac, the daemon's own included. Seen with GlobalProtect 6.2's system extension and Prisma Access. | pf mode cannot work (the daemon refuses it). No process can reach a lab DNS server on port 53. See below. |
| `GP_INPROCESS?` | No DNS packet for the lab name was seen within 10 seconds: GlobalProtect answered it inside its extension | Nothing at the packet level can see these queries. See below. |
| `ENCRYPTED_DNS` | A configuration profile enforces encrypted DNS or a DNS proxy | Ask IT. |
| `TLD_REGRESSION` | macOS 26+ with routed domains under private TLDs (`.internal`, `.test`, …) | pf mode is unaffected. Per-domain resolvers may fail. |

**If port 53 is hijacked (`DNS_HIJACK`)** the lab DNS servers are unreachable on port 53 from *any* program, `dig` included (`dig @198.51.100.7 www.apple.com` answering proves it). Two options:
1. Prisma Access **"Resolve Internal Domains"**, as below. It is the one fix that needs nothing on the Mac.
2. A relay in the lab that listens on a port other than 53 (port 54 was not intercepted in testing) and forwards to the lab DNS server. Point the server at it with `address = "<relay ip>:<port>"` and use `mode = "supplemental"`.

The DNS-proxy extension below does not help here: macOS runs one DNS proxy provider at a time, and GlobalProtect holds that slot.

**If GlobalProtect handles DNS in-process,** two options remain:
1. Ask IT to add the lab and staging zones to Prisma Access **"Resolve Internal Domains"**, with your lab DNS servers as the resolvers. This fixes every OS with no client software, **but only if Prisma Access can reach those DNS servers**. Its DNS proxy sends the queries from the mobile-user pool's gateway address, so Prisma Access needs a route to the lab DNS servers, and their ACLs must allow the mobile-user pool. Check with `route -n get <lab DNS IP>` while connected: `utun…` means the traffic already goes through Prisma Access, so this can work; `en0` means the server is only reachable locally, so it can't.
2. A `NEDNSProxyProvider` system extension: Apple's sanctioned interception point, which hands every DNS flow to this daemon on `127.0.0.1:53536` (`[listen] proxy`), with the server the app was asking, so bypass still works. A spike is in [macos/DNSProxyExtension](../macos/DNSProxyExtension/README.md). It needs an Apple Developer ID and the DNS-proxy entitlement, and it has not been built or run yet. Whether it can coexist with GlobalProtect's own proxy must be tested first ([TESTING.md](../macos/DNSProxyExtension/TESTING.md)).

## Modes (`[interception] mode`)
| Mode | Notes |
|---|---|
| `auto` | pf + supplemental (recommended) |
| `pf` | Capture only |
| `supplemental` | Apple-native per-domain resolvers only. Fine without GlobalProtect. Not enough on GP-scoped Macs. |
| `resolver-files` | `/etc/resolver/<domain>` files. For comparison and testing. |
| `override` | Experimental: takes over the primary service's DNS (often the VPN's) and keeps re-asserting it. Last resort. |
| `none` | Serve on the listen addresses only |

## Lab servers that are only on the local network
If a lab DNS server is reachable only on the LAN (not through the tunnel), pin its queries to the physical interface:
```toml
[[rule]]
domains = ["lab.example"]
target = "lab"
interface = "en0"     # "Process via en0"
```
GlobalProtect's "no direct access to local network" setting can still block this.

Chrome and other apps also need macOS **Local Network** permission to reach LAN hosts: System Settings → Privacy & Security → Local Network. Hosts reached through the VPN tunnel are not affected. See [macos-local-network.md](macos-local-network.md).

## Experiments for a failing Mac
To confirm the diagnosis by hand, run these in order:

1. Capture DNS packets: `sudo tcpdump -n -k NP -i pktap,all port 53`. While it runs, resolve a fresh name in another terminal: `dscacheutil -q host -a name x$RANDOM.lab.example`.
   - Packets from `mDNSResponder` on `utunN`: pf mode works.
   - No packets at all: GlobalProtect handles the lookup in-process.
2. Log lines with `service ID`: `log stream --predicate 'process == "mDNSResponder"' | grep -i "service id"`. These confirm scoping.
3. With ItsAlwaysDNS running: `sudo pfctl -a com.apple/itsalwaysdns -sr`, then `sudo pfctl -ss | grep 53535` while resolving. You should see the redirect state.
4. Survival test: toggle GlobalProtect, switch Wi-Fi, sleep and wake. `itsalwaysdns status` should recover within about 5 seconds, and lookups never fail.
