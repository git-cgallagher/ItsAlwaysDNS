# ItsAlwaysDNS DNS-proxy system extension

> **Status: compiles, not yet signed or run.** `UNSIGNED=1 ./build.sh` builds both targets cleanly on macOS 26 (Swift 6.2, 2026-10-12): the host app and the `com.apple.networkextension.dns-proxy` extension assemble and ad-hoc sign. It has **not** been Developer-ID signed, activated or run — macOS won't activate it without a Developer ID + the Network Extensions capability (README §1–2) and an MDM-approved DNS-proxy configuration. The daemon side (`src/proxyproto.rs`, the `[listen] proxy` listener) is unit-tested. [TESTING.md](TESTING.md) lists what to check on a real GlobalProtect Mac and has a results table to fill in.
>
> **Intended end-state (preferred architecture).** Rather than fight GlobalProtect for the single macOS DNS-proxy slot, have GlobalProtect **relinquish** it: IT configures GP to run as packet-tunnel/connectivity only (no GP DNS proxy — turn off GP/Prisma DNS handling for the client), and this extension becomes the one DNS proxy. It then routes lab zones to the lab DNS servers and everything else to the original/gateway resolver, all over GP's tunnel. This only works if (a) GP can be configured not to register its DNS proxy — otherwise it deregisters ours on every reconnect (TESTING.md §6.1) — and (b) the org accepts that Prisma DNS Security no longer sees DNS on those Macs (this extension is a router, not a threat-intel DNS filter).

A minimal macOS `NEDNSProxyProvider`, packaged as a system extension, that hands every DNS flow (any app's socket to UDP or TCP port 53) to the ItsAlwaysDNS daemon. Only use it when `sudo itsalwaysdns doctor` reports **`GP_INPROCESS?`**: GlobalProtect answers lab lookups inside its own Network Extension, so pf never sees a port-53 packet. Background: [docs/research/macos-globalprotect-dns.md §3.5](../../docs/research/macos-globalprotect-dns.md). Prisma Access **"Resolve Internal Domains"** is the alternative that needs no client software ([docs/macos.md](../../docs/macos.md)).

## How it works

```
app / mDNSResponder ──socket to :53──▶ kernel (NECP) ──flow──▶ DNSProxyProvider
                                                                  │
                     daemon reachable, flow not from the daemon   │   otherwise
                 ┌────────────────────────────────────────────────┴──────────────┐
                 ▼                                                               ▼
   127.0.0.1:53536  [header: original server, pid] + query          straight to the original
   itsalwaysdns routes by name:                                     server, from a source port
     lab name  → lab server                                         in 30000–30999
     otherwise → the original server from the header (bypass)
```

- **UDP flows:** one daemon socket per flow. Each datagram carries a header naming the server the app asked, and each reply echoes the header, so the reply goes back to the app as coming from that server.
- **TCP flows:** one daemon connection per flow. The header is sent once, then the app's length-prefixed DNS stream is copied unchanged in both directions.
- **The daemon's own queries** (its upstream forwards and health checks) are flows too. The extension recognises them by code-signing identifier (`itsalwaysdns`, `com.itsalwaysdns.daemon`) and sends them straight to their server. If that check ever misses, the daemon sees its own pid in the header and answers REFUSED. It logs `dns-proxy loop` rather than looping forever.
- **Fail open:** every 5 s the extension probes the daemon's TCP port. While the daemon is down, and for 5 s after any relay error, flows go straight to their original server. DNS then behaves as if the extension weren't installed.
- **pf coexistence:** direct sockets bind a source port in `pf_source_ports` (default 30000–30999). The pf anchor already exempts that range, so `mode = "auto"` keeps working with the extension installed. Without that, pf would redirect the daemon's own upstream queries back to the daemon.

### Daemon side (in this repo)
- [`src/proxyproto.rs`](../../src/proxyproto.rs) defines the header, all big-endian:
  - magic `IA`, then version `1`
  - address family: `0` unknown, `4` or `6`
  - original port (2 bytes)
  - pid (4 bytes)
  - original address: 0, 4 or 16 bytes
- `[listen] proxy`: loopback UDP+TCP addresses for header-framed flows. The default on macOS is `["127.0.0.1:53536"]`; other platforms have none. A bind failure only logs a warning. The plain listener (`53535`) and pf mode are unchanged.
- In the query log, proxied queries show `client = "pid N (dns-proxy)"`, and `original_server` comes from the header. `ps -p N` names the app that asked.
- An older daemon without the proxy listener: run `enable --plain --port 53535`. Routing works, but unrouted names go to the daemon's system servers instead of the original server.

## What you need
- A Mac with Xcode 15 or later. The command line tools are enough for `build.sh`.
- macOS 13 or later on the test Mac.
- An Apple Developer Program team, with access to Certificates, Identifiers & Profiles.
- A **Developer ID Application** certificate (and private key) in the login keychain. Add **Developer ID Installer** for a `.pkg`.
- ItsAlwaysDNS installed and running (`docs/mac-first-run.md`), version with `[listen] proxy`.

## 1. Apple Developer setup (once)
On developer.apple.com → Certificates, Identifiers & Profiles:

1. **App IDs**: Identifiers → + → App IDs → App. Create two explicit IDs (the defaults below; change `APP_ID`/`EXT_ID` for build.sh if you pick others):

   | Bundle ID | Capabilities |
   |---|---|
   | `com.itsalwaysdns.proxy` (host app) | **Network Extensions**, **System Extension** |
   | `com.itsalwaysdns.proxy.extension` (the extension) | **Network Extensions** |

   On macOS, Network Extensions covers the DNS proxy for Developer ID. No separate entitlement request is needed (TN3134).
2. **Provisioning profiles**: Profiles → + → Distribution → **Developer ID**. Create one profile per App ID, choosing your Developer ID Application certificate. Download both into `profiles/`:
   - `profiles/app.provisionprofile`
   - `profiles/extension.provisionprofile`

   A Developer ID profile grants `com.apple.developer.networking.networkextension = dns-proxy-systemextension`. This is the `-systemextension` value that the entitlements files use. `build.sh` refuses profiles that don't match.
3. **Notarization credentials** (once per Mac): create an app-specific password at account.apple.com, then:
   ```bash
   xcrun notarytool store-credentials itsalwaysdns --apple-id you@example.com --team-id ABCDE12345
   ```

## 2. Build and sign
```bash
cd macos/DNSProxyExtension
UNSIGNED=1 ./build.sh                    # first: does it compile? (no certificate needed)
TEAM_ID=ABCDE12345 ./build.sh            # signed with "Developer ID Application"
TEAM_ID=ABCDE12345 NOTARIZE=1 NOTARY_PROFILE=itsalwaysdns ./build.sh
```

`build.sh` does the following:
1. Compiles both targets with `swiftc` as universal binaries (`ARCHS` overrides).
2. Assembles `build/ItsAlwaysDNS Proxy.app`, with the extension at `Contents/Library/SystemExtensions/com.itsalwaysdns.proxy.extension.systemextension`.
3. Embeds the profiles.
4. Signs inside-out, with the hardened runtime and a secure timestamp.
5. Writes the MDM profile (`build/ItsAlwaysDNS-DNSProxy.mobileconfig`).

The build number is a timestamp, because macOS replaces an installed extension only when the version changes.

Prefer Xcode? The sources drop into a standard project: an App target and a System Extension target with the "Embed System Extensions" phase. Use the same Info.plist keys and entitlements, and manual signing with the two profiles.

**Notarization:** a Developer ID system extension must be notarized before macOS activates it. A build you just made yourself sometimes activates without it because it isn't quarantined, but don't rely on that. `NOTARIZE=1` submits the app, waits, staples it and checks it with `spctl`. For a package, add `PKG=1 INSTALLER_IDENTITY="Developer ID Installer: Name (ABCDE12345)"`. The package is notarized and stapled too.

## 3. Install and activate (by hand)
```bash
sudo ditto "build/ItsAlwaysDNS Proxy.app" "/Applications/ItsAlwaysDNS Proxy.app"   # must be in /Applications
"/Applications/ItsAlwaysDNS Proxy.app/Contents/MacOS/ItsAlwaysDNSProxy" install
```

`install` does two things:
1. **Activates the extension.** Approve it in System Settings:
   - macOS 15 and later: General → Login Items & Extensions → Network Extensions.
   - macOS 13–14: Privacy & Security → "System software … was blocked" → Allow.
2. **Saves the DNS proxy configuration.** macOS asks *"ItsAlwaysDNS Proxy" would like to add proxy configurations*: choose Allow.

Opening the app without arguments shows the same actions as buttons. Other verbs: `status`, `enable`, `disable`, `remove`, `deactivate`, `help`.

Check:
```bash
systemextensionsctl list | grep itsalwaysdns            # [activated enabled]
"/Applications/ItsAlwaysDNS Proxy.app/Contents/MacOS/ItsAlwaysDNSProxy" status
log show --last 5m --predicate 'subsystem == "com.itsalwaysdns.dnsproxy"'   # "started with settings from …"
itsalwaysdns log -w -n 20                                # "[from pid N (dns-proxy), asked …]"
```

Then follow [TESTING.md](TESTING.md).

## 4. Silent deployment with MDM
Approving the extension and the proxy without prompts needs MDM: device-scoped profiles from an MDM the Mac is enrolled in, with user approval or Automated Device Enrollment. The pieces are:

1. **The app**: the signed and notarized `build/ItsAlwaysDNS-Proxy.pkg`, deployed to `/Applications`.
2. **`build/ItsAlwaysDNS-DNSProxy.mobileconfig`**, generated from [mdm/ItsAlwaysDNS-DNSProxy.mobileconfig](mdm/ItsAlwaysDNS-DNSProxy.mobileconfig). It has two payloads:
   - **System Extensions** (`com.apple.system-extension-policy`): `AllowedSystemExtensions = {TEAMID: [com.itsalwaysdns.proxy.extension]}` and `AllowedSystemExtensionTypes = {TEAMID: [NetworkExtension]}`. This pre-approves the extension.
   - **DNS Proxy** (`com.apple.dnsProxy.managed`): `AppBundleIdentifier = com.itsalwaysdns.proxy`, `ProviderBundleIdentifier = com.itsalwaysdns.proxy.extension`, and a `ProviderConfiguration` with the extension's settings. This installs and enables the proxy configuration, so the app's `enable` step and its prompt aren't needed.

   In Jamf or Intune, build the same two payloads in their UI if you prefer. If the console asks for the provider's designated requirement, `build.sh` prints it.
3. **Activation**: the policy approves the extension but doesn't install it. The app must still request activation once, as the logged-in user. For example, from the package's postinstall or an MDM script:
   ```bash
   launchctl asuser "$(id -u "$(stat -f %Su /dev/console)")" \
     "/Applications/ItsAlwaysDNS Proxy.app/Contents/MacOS/ItsAlwaysDNSProxy" activate
   ```

Conflicts to check first:
- An encrypted-DNS payload (`com.apple.dnsSettings.managed`) and a DNS proxy are mutually exclusive: enabling one disables the other (Apple DTS). `itsalwaysdns doctor` reports it as `ENCRYPTED_DNS`.
- GlobalProtect's own DNS proxy payload (`globalprotect-spdns-uuid`): see TESTING.md.

## Settings (`ProviderConfiguration`)
| Key | Default | Meaning |
|---|---|---|
| `daemonHost`, `daemonPort` | `127.0.0.1`, `53536` | The daemon's `[listen] proxy` |
| `framed` | `true` | Send the header. `false` sends plain DNS, e.g. to port 53535 of an older daemon |
| `bypassSigningIdentifiers` | `itsalwaysdns`, `com.itsalwaysdns.daemon` | Flows from these code-signing identifiers go straight to their server. Check the daemon's with `codesign -dv "/Library/Application Support/ItsAlwaysDNS/bin/itsalwaysdns" 2>&1 \| grep Identifier`. |
| `sourcePorts` | `30000-30999` | Source ports for direct flows. Must match the daemon's `pf_source_ports` |
| `daemonRetrySeconds` | `5` | How long new flows go direct after a daemon error |

The extension loads these with `NEDNSProxyManager.loadFromPreferences`, because `NEDNSProxyProvider` has no configuration accessor. If that fails, it uses the defaults and logs `settings from defaults (…)`. That this load works inside the provider is **unverified**.

## Remove
```bash
"/Applications/ItsAlwaysDNS Proxy.app/Contents/MacOS/ItsAlwaysDNSProxy" remove       # configuration
"/Applications/ItsAlwaysDNS Proxy.app/Contents/MacOS/ItsAlwaysDNSProxy" deactivate   # extension (asks to confirm)
sudo rm -rf "/Applications/ItsAlwaysDNS Proxy.app"
```
Run `deactivate` before deleting the app. Under MDM, remove the profile instead.

## Known gaps and unverified assumptions
- **Not compiled or run.** API use follows the macOS 13–15 SDK headers as recalled. It uses the `NWHostEndpoint` flow APIs, deprecated in macOS 15 but still available.
- **Coexistence with GlobalProtect's DNS proxy is the open question.**
  - Apple DTS says two DNS proxies can run, in an order nobody controls.
  - Field reports show `nesessionmanager` deregistering one of them (`Deregister DNS Proxy Session`, stop reason 9).
  - If GlobalProtect's proxy wins, or it sees the flow first and answers in-process, this extension can't help. Use Prisma Access "Resolve Internal Domains".
- The daemon's upstream queries pass *through* this extension. If GlobalProtect's proxy runs after ours, it then sees them too, addressed to the lab server, and may re-steer them.
- `sourceAppSigningIdentifier` for an ad-hoc-signed daemon is assumed to be its file name (`itsalwaysdns`). The loop guard catches a mismatch. Fix it with `enable --bypass <identifier>`.
- Port 53 only: DoH and DoT from browsers bypass every DNS proxy (see `itsalwaysdns browser`). mDNSResponder stops using DDR-discovered encrypted DNS while a DNS proxy runs.
- Scoped IPv6 link-local servers (`fe80::…%en0`) lose their scope in the header, so bypass to them fails.
- The proxy port accepts any local process. A sender can name any server as "original", but it could query that server directly anyway, so this gives no new reach.
