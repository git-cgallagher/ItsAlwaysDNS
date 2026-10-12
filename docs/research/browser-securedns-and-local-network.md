# Browser Secure DNS and macOS local network access

Research notes for ItsAlwaysDNS. Compiled 2026-10-12.

ItsAlwaysDNS routes DNS per domain (for example `*.lab.example` to `10.0.10.53`) by controlling the operating system's resolver. Browsers that use DNS-over-HTTPS (DoH, "Secure DNS") send queries straight to a public resolver over HTTPS, so ItsAlwaysDNS never sees them. On macOS there is a second, separate problem: Local Network privacy can block a browser from connecting to LAN hosts even when DNS resolves correctly.

Each fact is tagged with how well it is supported:

- **[Official]**: vendor documentation from Google/Chromium, Microsoft, Brave, Mozilla, or Apple.
- **[Source]**: read directly from Chromium, Brave, or Firefox source on the `main` branch in October 2026. This is how the code behaves today, but the vendor does not promise it and it can change without notice.
- **[Community]**: forum posts, vendor blogs, or third-party write-ups. These are useful but unverified.

---

## 0. Summary and recommendations

1. **The only robust machine-wide control for Chromium browsers is the mandatory `DnsOverHttpsMode` policy set to `"off"`.** Google documents it as mandatory-only ("Can be recommended: No"), and it refreshes dynamically [Official]. Chrome, Edge, Brave, and Chromium all support it. The mechanics are the same in each; only the registry key, macOS preference domain, and Linux directory differ (Section 1.3).
2. **On a Mac without MDM, a mandatory Chrome policy needs a configuration profile.** Apple documents the ManagedPreferences payload as "Allow manual install: macOS" [Official], but the user has to approve it in System Settings. Since Big Sur, profiles can't be installed silently from the command line [Community]. A plain `defaults write com.google.Chrome …` only lands at the **Recommended** level [Official, Chromium Mac quick start], which `DnsOverHttpsMode` does not officially support. A file written directly into `/Library/Managed Preferences` reportedly disappears at reboot on Macs without MDM [Community], and MDM overwrites it on managed Macs.
3. **Firefox is easier.**
   - On macOS, `sudo defaults write /Library/Preferences/org.mozilla.firefox …` is an officially documented policy source [Official].
   - Firefox also has `DNSOverHTTPS.ExcludedDomains`, which keeps DoH on but sends specific domains to the system resolver. That is a better fit for ItsAlwaysDNS than disabling DoH entirely.
   - Use `Locked: true`. Without it, the policy only changes default preference values, and a user's own DoH choice still wins [Source].
4. **Desktop Chrome has no per-domain exclusion.** `DnsOverHttpsExcludedDomains` and `DnsOverHttpsIncludedDomains` exist, but only on ChromeOS 131+ [Official].
5. **Side effect to warn users about:** any machine-level policy makes Chrome, Edge, and Brave treat themselves as enterprise-managed. They show "Managed by your organization" [Official] and lock the Secure DNS setting. Chrome also turns automatic DoH off by itself once *any* machine-level policy exists [Official blog; Source].
6. **macOS Local Network privacy (macOS 15+) does not apply to traffic through a VPN tunnel.** Apple defines a "local network" as one on a broadcast-capable interface (Wi-Fi or Ethernet), "but not cellular (WWAN) or VPN", and only for traffic that is "not forwarded by a router" [Official, TN3179]. So with GlobalProtect full tunnel, lab hosts reached through `utun*` aren't affected. Hosts on the directly attached Wi-Fi or Ethernet subnet are.
7. **Our daemon is exempt.** macOS automatically allows `launchd` daemons, anything running as root, and command-line tools run from Terminal or SSH [Official]. `launchd` **agents** are not exempt, and a daemon that changes its user ID can run into trouble [Official, Apple DTS on forums].
8. **MDM cannot pre-approve Local Network access** [Official, TN3179], and the PPPC payload has no Local Network key [Official]. Per TN3179 there's no supported way to reset a Local Network decision before macOS 27.2, which adds +/− buttons to the list. The `tccutil` "fixes" circulating online are not supported by Apple [Community].

---

## 1. Browser Secure DNS

### 1.1 Chromium policy semantics

All facts below come from Chromium's policy definitions (`components/policy/resources/templates/policy_definitions/…`), which generate the Chrome Enterprise policy list, and from the matching Microsoft Edge pages.

#### `DnsOverHttpsMode` [Official]

| Property | Value |
|---|---|
| Type | `string-enum` (Windows `REG_SZ`; macOS `<string>`; Linux JSON string) |
| Values | `"off"` disables DoH. `"automatic"` tries DoH first and may fall back to insecure DNS on error. `"secure"` uses DoH only and fails to resolve on error. |
| Supported | Chrome desktop 78+, ChromeOS 78+, Android 85+. Edge Windows/macOS 83+. |
| Default for enterprise users | `off` (`default_for_enterprise_users: 'off'`) |
| Unset behavior (doc text) | "If this policy is unset, for managed devices DNS-over-HTTPS queries will not be sent. Otherwise, the browser may send DNS-over-HTTPS requests to a resolver associated with the user's configured system resolver." |
| Dynamic refresh | Yes. Per-profile: No (browser-wide, stored in Local State). |
| Can be recommended | **No.** The YAML has no `can_be_recommended`, and the generator defaults it to `False` [Source]. Edge's page says "Can be recommended: No" explicitly [Official]. |
| Caveat in the doc | The policy "will only set the default mode for each query. The mode may be overridden for special types of queries such as requests to resolve a DNS-over-HTTPS server hostname." |

#### `DnsOverHttpsTemplates` [Official]

- One or more space-separated DoH URI templates.
- Required (non-empty) when the mode is `secure`.
- In `automatic` mode, if this is unset, Chrome uses hard-coded mappings to "upgrade the user's current DNS resolver to a DoH resolver operated by the same provider."
- A template containing a `{?dns}` variable makes Chrome use GET; otherwise it uses POST. Malformed templates are ignored.
- Supported on Chrome 80+.
- **Possible alternative design (not researched further):** ItsAlwaysDNS could run its own local DoH endpoint and push `DnsOverHttpsMode=secure` plus `DnsOverHttpsTemplates=https://<local>/dns-query`. Chrome would then send *all* DNS to us. This needs a TLS certificate Chrome trusts, and it's more invasive than turning DoH off.

#### `BuiltInDnsClientEnabled` [Official, with Source detail]

- This chooses the software stack Chrome uses for **non-DoH** lookups: Chrome's built-in asynchronous DNS client, or the OS resolver (`getaddrinfo`).
- The doc text says it "does not affect which DNS servers are used" and "does not control if DNS-over-HTTPS is used". Chrome always uses its own resolver for DoH.
- Enabled or unset means the built-in client is used. Disabled means "the built-in DNS client will only be used when DNS-over-HTTPS is in use."
- Supported on Chrome 25+. Dynamic refresh: yes.
- The built-in client is on by default on macOS, Windows, Linux, ChromeOS, and Android (`net::features::kAsyncDns`) [Source].

**How the built-in client treats split or per-domain DNS on each OS [Source].** When Chrome sees a configuration it can't model, it sets `DnsConfig::unhandled_options`. It then **clears the nameservers and uses the system resolver** for insecure lookups. It also **skips the automatic DoH upgrade** (`UpdateConfigForDohUpgrade` in `net/dns/dns_client.cc`).

| OS | When Chrome gives up and uses the OS resolver |
|---|---|
| macOS | `dns_config_watcher_mac.cc` calls `dns_configuration_copy()` and counts unscoped resolvers that have nameservers, skipping `mdns` ones. If there is more than one, the configuration is unhandled. The code comment reads "DnsClient can't handle domain-specific unscoped resolvers". So `/etc/resolver/<domain>` files and SCDynamicStore supplemental match domains (including VPN split DNS) make Chrome use `getaddrinfo` (mDNSResponder), which honors per-domain routing. With only one default resolver (for example ItsAlwaysDNS on `127.0.0.1`), Chrome queries that server directly, which also reaches us. |
| Windows | `dns_config_service_win.cc` treats the configuration as unhandled if any of these is present: NRPT rules, a WinHTTP proxy, any PPP-type (VPN) adapter, or adapter-specific nameservers that differ between adapters. Chrome also forces the OS resolver when Windows Zero Trust DNS is on. |
| Linux | `dns_config_service_linux.cc` checks `nsswitch.conf`. The configuration is compatible only for `files` followed by `dns`, or `files` followed by `resolve` when `/etc/resolv.conf` points to systemd-resolved. Other services (mdns, nis, unknown) make Chrome use `getaddrinfo`. With systemd-resolved the nameserver is the `127.0.0.53` stub, so per-link routing still applies. |

**Conclusion:** we don't need `BuiltInDnsClientEnabled=false` for correctness in our designs. It's an optional extra for edge cases or debugging. It is not a substitute for turning off DoH.

#### Policies that look relevant but don't apply to desktop

- `DnsOverHttpsExcludedDomains` and `DnsOverHttpsIncludedDomains` are `chrome_os:131-` only [Official].
- `DnsOverHttpsTemplatesWithIdentifiers` and `DnsOverHttpsSalt` are ChromeOS only.
- `OutOfProcessSystemDnsResolutionEnabled` is Linux/Android only and only affects where `getaddrinfo` runs.

### 1.2 When Chrome uses DoH automatically, and when it turns itself off

**Official behavior** (Chromium blog, "A safer and more private browsing experience with Secure DNS", May 2020, plus the policy docs):

- The default is "same-provider upgrade". Chrome "maintains a list of DNS providers known to support DNS-over-HTTPS" and upgrades only when the user's current DNS provider is on that list. On any DoH hiccup it falls back to the provider's regular DNS.
- "Chrome will disable Secure DNS if it detects a managed environment via the presence of one or more enterprise policies."
- Chrome disables it on Windows when parental controls are on.
- Choosing a specific provider in settings puts Chrome in **no-fallback** mode, which is `secure` mode.

**From current source** (`chrome/browser/net/stub_resolver_config_reader.cc`, `net/dns/dns_client.cc`) [Source]:

- `ShouldDisableDohForManaged()` returns true in two cases unless `DnsOverHttpsMode` is itself set as policy:
  - on Windows, when the device is domain-joined (`base::win::IsEnrolledToDomain()`)
  - on desktop platforms, when `browser_policy_connector()->HasMachineLevelPolicies()`, meaning **any** machine-level policy is present
- The automatic upgrade is **skipped** when the system configuration is "unhandled" (Section 1.1), so most split-DNS setups on macOS and Windows never auto-upgrade.
- When the system nameserver is loopback or private (for example ItsAlwaysDNS at `127.0.0.1`, or the GlobalProtect DNS server), the upgrade table has no match. Chrome also does **not** apply its newer "fall back to a well-known DoH provider" behavior when a local nameserver is present, unless the feature `DohFallbackAllowedWithLocalNameservers` (off by default) is enabled. The user preference is `dns_over_https.automatic_mode_fallback_to_doh`.
- In `automatic` mode a negative answer from DoH (NXDOMAIN) does not end the lookup. The job moves on to the insecure or system task. In `secure` mode there is no fallback.

**What this means for ItsAlwaysDNS:**

The real breakage cases are:

1. **The user picked a provider** such as Cloudflare, Google, or a custom URL. That is `secure` mode, so internal names fail with `ERR_NAME_NOT_RESOLVED` or `DNS_PROBE_FINISHED_NXDOMAIN`.
2. **Split-horizon names.** In `automatic` mode, if the public DoH resolver returns a public answer for an internal name, that answer wins.
3. **Upgradeable primary resolver.** The primary system resolver is a public, upgradeable one such as `8.8.8.8` or `1.1.1.1`, and Chrome sees a configuration it can handle.

Setting the policy to `off` covers all three, and it doesn't depend on behavior Chrome could change.

### 1.3 Setting machine-wide policy, per OS

#### Policy locations by browser

| Browser | Windows registry (mandatory) | macOS preference domain | Linux managed directory |
|---|---|---|---|
| Google Chrome (all channels) | `HKLM\SOFTWARE\Policies\Google\Chrome` [Official] | `com.google.Chrome`, which all Chrome channels read [Official, Source: `chrome_browser_policy_connector.cc`] | `/etc/opt/chrome/policies/managed/*.json` [Official] |
| Chromium | `HKLM\SOFTWARE\Policies\Chromium` [Source: `writer_configuration.py`] | `org.chromium.Chromium`; non-Google builds use the app's base bundle ID [Source] | `/etc/chromium/policies/managed/` [Official, Chromium Linux quick start]. Ubuntu's package uses `/etc/chromium-browser/policies/managed/` [Official], and the Ubuntu snap reportedly reads `/etc/chromium-browser/policies` [Community]. |
| Microsoft Edge | `HKLM\SOFTWARE\Policies\Microsoft\Edge`, value type `REG_SZ` [Official] | `com.microsoft.Edge`, which all channels read since 78.0.249.2 [Official] | `/etc/opt/edge/policies/managed/*.json` [Community, not in Microsoft Learn] |
| Brave | `HKLM\SOFTWARE\Policies\BraveSoftware\Brave` [Source: `brave-core/chromium_src/.../writer_configuration.py`] | `com.brave.Browser`. Beta is `com.brave.Browser.beta` and Nightly is `com.brave.Browser.nightly` [Official, Brave "Group Policy" article via search excerpt; Source: Brave `BRANDING`]. | `/etc/brave/policies/managed/` [Source: `linux_policy_path: '/etc/brave/policies/'`] |
| Firefox | `HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS\…` [Official] | `org.mozilla.firefox`, which needs `EnterprisePoliciesEnabled=true` [Official] | `/etc/firefox/policies/policies.json` [Official] |

Each Chromium browser also has a `…\Recommended` subkey on Windows and a `recommended/` directory on Linux. Don't use them for `DnsOverHttpsMode`, because it can't be recommended.

#### macOS (Chrome, Edge, Brave, Chromium)

**How Chrome reads Mac policy [Source: `policy_loader_mac.mm`]:**

- Chrome calls `CFPreferencesCopyAppValue(key, "com.google.Chrome")` for each policy.
- If `CFPreferencesAppValueIsForced()` is true, the value is **Mandatory**. Otherwise it is **Recommended** at user scope.
- Forced values come from managed preferences, meaning configuration profiles that land in `/Library/Managed Preferences/…`.
- Scope is Machine when the forced value is visible for any user (`/Library/Managed Preferences/com.google.Chrome.plist`). It is User when it comes from `/Library/Managed Preferences/<user>/…`.

The options:

| Method | Resulting level | Survives reboot? | Notes |
|---|---|---|---|
| **Configuration profile** with a `com.apple.ManagedClient.preferences` payload, domain `com.google.Chrome`, under `Forced` | Mandatory, machine scope | Yes | Apple lists ManagedPreferences as "Allow manual install: macOS" [Official]. On a Mac without MDM, the user installs it through **System Settings > General > Device Management**: double-click it under "Downloaded", review, then Install [Official, Apple Mac Help]. Google's Mac quick start converts a `com.google.Chrome.plist` into a profile with `mcxToProfile.py --plist com.google.Chrome --identifier com.google.Chrome` [Official]. |
| `defaults write com.google.Chrome DnsOverHttpsMode -string off` (user domain), or `sudo defaults write /Library/Preferences/com.google.Chrome …` | **Recommended** | Yes | Chromium's Mac quick start says: "the policy will be set at the recommended level, not mandatory" and "not recommended … for production" [Official]. `DnsOverHttpsMode` "can't be recommended". Chromium has no generic runtime check that rejects it, so it probably acts as a *default*, and a user's explicit choice in settings still wins [Source; behavior not documented]. **Best effort only.** Check `chrome://policy`, which shows Level = Recommended. |
| Writing `/Library/Managed Preferences/com.google.Chrome.plist` by hand | Mandatory, until it disappears | **No** on Macs without MDM | "macOS clears `/Library/Managed Preferences/` at every boot on a Mac that is not enrolled in an MDM" [Community, NetBird docs; Jamf forum reports]. On MDM-enrolled Macs, the management stack regenerates this directory from the installed profiles, so hand edits get overwritten [Community]. Google's own cleanup article lists both `/Library/Preferences/com.google.Chrome.plist` and `/Library/Managed Preferences/com.google.Chrome.plist` as places admins create files by hand [Official]. |
| `profiles install` or `profiles -I` from a script | n/a | n/a | Developers report this doesn't work on macOS 11 Big Sur and later, with no replacement API. The workaround is to `open` the `.mobileconfig` and send the user to System Settings [Community, Apple Developer Forums thread 658667]. |

**MDM-managed Macs:**

- If the organization already manages `com.google.Chrome`, don't compete with it. Apple doesn't document what happens when two profiles set the same key in the same domain, and admins report it as unpredictable [Community].
- To detect MDM enrollment, run `profiles status -type enrollment`.
- The right path is to ask IT to push `DnsOverHttpsMode=off`, or to verify their value.

**Profile template.** This single profile covers all four Chromium browsers plus Firefox, so the user approves once. Generate fresh UUIDs for every install.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadScope</key><string>System</string>
  <key>PayloadIdentifier</key><string>com.example.itsalwaysdns.browser-dns</string>
  <key>PayloadUUID</key><string>00000000-0000-0000-0000-000000000001</string>
  <key>PayloadDisplayName</key><string>ItsAlwaysDNS: browser Secure DNS off</string>
  <key>PayloadDescription</key><string>Disables browser DNS-over-HTTPS so ItsAlwaysDNS per-domain routing applies.</string>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.ManagedClient.preferences</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadIdentifier</key><string>com.example.itsalwaysdns.browser-dns.prefs</string>
      <key>PayloadUUID</key><string>00000000-0000-0000-0000-000000000002</string>
      <key>PayloadContent</key>
      <dict>
        <key>com.google.Chrome</key>
        <dict><key>Forced</key><array><dict><key>mcx_preference_settings</key><dict>
          <key>DnsOverHttpsMode</key><string>off</string>
        </dict></dict></array></dict>
        <key>com.microsoft.Edge</key>
        <dict><key>Forced</key><array><dict><key>mcx_preference_settings</key><dict>
          <key>DnsOverHttpsMode</key><string>off</string>
        </dict></dict></array></dict>
        <key>com.brave.Browser</key>
        <dict><key>Forced</key><array><dict><key>mcx_preference_settings</key><dict>
          <key>DnsOverHttpsMode</key><string>off</string>
        </dict></dict></array></dict>
        <key>org.chromium.Chromium</key>
        <dict><key>Forced</key><array><dict><key>mcx_preference_settings</key><dict>
          <key>DnsOverHttpsMode</key><string>off</string>
        </dict></dict></array></dict>
        <key>org.mozilla.firefox</key>
        <dict><key>Forced</key><array><dict><key>mcx_preference_settings</key><dict>
          <key>EnterprisePoliciesEnabled</key><true/>
          <key>DNSOverHTTPS</key>
          <dict>
            <key>Enabled</key><false/>
            <key>Locked</key><true/>
          </dict>
        </dict></dict></array></dict>
      </dict>
    </dict>
  </array>
</dict>
</plist>
```

Notes on the profile:

- An unsigned profile shows as "Unverified" in System Settings. It can be signed with a code-signing identity, for example `security cms -S -N "<identity>" -i in.mobileconfig -o out.mobileconfig`.
- Every change to the profile means the user installs it again. That makes a per-domain list such as Firefox `ExcludedDomains` awkward to keep in sync on macOS.

#### Windows

- Chrome reads both `HKLM` (machine scope) and `HKCU` (user scope) under `SOFTWARE\Policies\<vendor>\<product>` [Source: `policy_loader_win.cc`]. Machine policy takes precedence.
- `HKLM\SOFTWARE\Policies` is a shared key that is not redirected for 32/64-bit, so one write covers both views.
- `DnsOverHttpsMode` is not on Chromium's "sensitive" list. That list contains policies honored only on domain-joined or MDM-managed Windows, and the YAML has no `sensitive: true`. So the policy works on standalone home and dev machines too [Source].
- If Group Policy or Intune manages the same key, its refresh will overwrite our value. In that case detect it and defer to IT.

```bat
reg add "HKLM\SOFTWARE\Policies\Google\Chrome"         /v DnsOverHttpsMode /t REG_SZ /d off /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Edge"        /v DnsOverHttpsMode /t REG_SZ /d off /f
reg add "HKLM\SOFTWARE\Policies\BraveSoftware\Brave"   /v DnsOverHttpsMode /t REG_SZ /d off /f
reg add "HKLM\SOFTWARE\Policies\Chromium"              /v DnsOverHttpsMode /t REG_SZ /d off /f
:: Firefox
reg add "HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" /v Enabled /t REG_DWORD /d 0 /f
reg add "HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" /v Locked  /t REG_DWORD /d 1 /f
:: Firefox alternative: keep DoH but exclude routed suffixes (values named 1, 2, 3, ...)
reg add "HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS\ExcludedDomains" /v 1 /t REG_SZ /d lab.example /f
```

To check: `reg query "HKLM\SOFTWARE\Policies\Google\Chrome" /v DnsOverHttpsMode`. When removing, delete only values we created, and only if they still hold the value we wrote.

#### Linux

- Chrome merges every `*.json` file in `/etc/opt/chrome/policies/managed/`.
- "Don't set the same policy in more than one file … it's unclear which of the values you specify will be applied" [Official]. So scan the directory for an existing `DnsOverHttpsMode` before adding our file.
- Files must not be writable by non-admins [Official].
- Google says to restart Chrome [Official]. The `ConfigDirPolicyLoader` also watches the directory, and the policy supports dynamic refresh [Source].

```json
// /etc/opt/chrome/policies/managed/itsalwaysdns.json  (same content for edge/brave/chromium dirs)
{ "DnsOverHttpsMode": "off" }
```

**Snap and Flatpak builds can't see `/etc`.**

- Chromium's snap reportedly reads `/etc/chromium-browser/policies` through a system-files interface [Community].
- Flatpak Chromium uses an extension point instead of a host path [Community].
- Brave's Flatpak policy path is unclear [Community].
- Treat all three as "detect and tell the user"; don't promise automatic coverage.

#### Firefox (all OSes)

**`DNSOverHTTPS` policy** [Official, Firefox Admin Docs; Source: `Policies.sys.mjs`]

| Key | Meaning |
|---|---|
| `Enabled` | `true` sets `network.trr.mode=2` (or `3` if `Fallback:false`). `false` sets mode `5` (off by choice). |
| `ProviderURL` | Sets `network.trr.uri`. |
| `Locked` | Locks the prefs. **Without it, the policy only sets *default* pref values (`setDefaultPref`), so a user's own choice, such as Max Protection, still wins** [Source]. |
| `ExcludedDomains` | Sets `network.trr.excluded-domains` (comma-joined). These domains are "resolved by the system resolver instead. Use this for internal hostnames." |
| `Fallback` | Whether to fall back to the system resolver on DoH failure. |

**`network.trr.mode` values** [Source: `StaticPrefList.yaml`]:

| Value | Meaning |
|---|---|
| 0 | Default off |
| 1 | Reserved, off |
| 2 | TRR first, with fallback |
| 3 | TRR only |
| 4 | Reserved, off |
| 5 | Off by choice |

**Policy file locations:**

- **Windows:** registry as above. A `distribution\policies.json` next to `firefox.exe` also works.
- **macOS:** `org.mozilla.firefox` preferences. `EnterprisePoliciesEnabled` must be set first [Official, `policy-templates/mac/README.md`]. Non-MDM commands are officially documented:
  ```sh
  sudo defaults write /Library/Preferences/org.mozilla.firefox EnterprisePoliciesEnabled -bool TRUE
  sudo defaults write /Library/Preferences/org.mozilla.firefox DNSOverHTTPS__Enabled -bool FALSE
  sudo defaults write /Library/Preferences/org.mozilla.firefox DNSOverHTTPS__Locked  -bool TRUE
  # or: ... DNSOverHTTPS__ExcludedDomains -array "lab.example" "corp.example"
  ```
  Keys separated by `__` are unflattened into nested dictionaries [Source: `macOSPoliciesParser.sys.mjs`]. The other option, `Firefox.app/Contents/Resources/distribution/policies.json` [Official], means writing inside a signed app bundle. Since macOS 13, the App Management privacy protection can block that, and updates may replace the bundle [Community/Apple WWDC22]. **Prefer the preferences domain.**
- **Linux:** `/etc/firefox/policies/policies.json` [Official]. It's a **single file**, so merge with any existing content rather than overwriting it. When the system file exists, Firefox uses it *instead of* `<installdir>/distribution/policies.json` [Source: `JSONPoliciesProvider`]. Flatpak builds use `/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/<arch>/<branch>/policies/policies.json` [Official].
  ```json
  { "policies": { "DNSOverHTTPS": { "Enabled": false, "Locked": true } } }
  ```

**Precedence:** since Firefox 87, platform policies (GPO or macOS profile/preferences) and `policies.json` are merged. On conflicts the platform policy wins [Community, SUMO thread quoting the release notes; Source: `CombinedProvider`, where JSON is added first and platform sources after].

**Firefox turns its own default DoH off when** [Source: `DoHHeuristics.sys.mjs`, `DoHController.sys.mjs`]:

- the canary domain `use-application-dns.net` fails to resolve [Official, SUMO]
- parental controls are detected
- *any* enterprise policy is active (`policy_without_doh` puts the controller in the `policyDisabled` state)
- the platform reports a VPN, proxy, or NRPT rules (`nsINetworkLinkService.platformDNSIndications`)

These checks only affect the default rollout, not DoH the user turned on. Firefox also adds the system's DNS search domains to the TRR exclusion list (`network.trr.split_horizon_mitigations=true`; on macOS it reads `res.dnsrch`). It always excludes `localhost,local` and names in `/etc/hosts`. Firefox does **not** read `/etc/resolver/*` supplemental domains, so ItsAlwaysDNS routes still need `ExcludedDomains` or DoH off.

**Restart:** Firefox reads policies at startup. Restart, then check `about:policies` [Official].

### 1.4 Detecting the effective state

| Browser | In the browser | Programmatically |
|---|---|---|
| Chrome, Edge, Brave | `chrome://policy` (or `edge://policy`, `brave://policy`). It shows Value, **Source** (Platform/Cloud), **Applies to** (Machine/Current user), **Level** (Mandatory/Recommended), and **Status** (OK/Error). Use "Reload policies" to re-read [Official]. Also `chrome://settings/security` → "Use secure DNS", which shows a building icon when managed. | **macOS:** `CFPreferencesCopyAppValue` plus `CFPreferencesAppValueIsForced` on the domain, the same calls Chrome uses. Or read `/Library/Managed Preferences/com.google.Chrome.plist` and `/Library/Managed Preferences/<user>/com.google.Chrome.plist`. **Windows:** read `HKLM` and `HKCU` `…\Policies\…`. **Linux:** parse the JSON in the managed directory. **User's own non-policy choice:** read `dns_over_https.mode` and `dns_over_https.templates` from the `Local State` JSON file [Source: `pref_names.h`]. Paths: macOS `~/Library/Application Support/Google/Chrome/Local State`; Windows `%LOCALAPPDATA%\Google\Chrome\User Data\Local State`; Linux `~/.config/google-chrome/Local State`. Read-only: don't edit it. |
| Firefox | `about:policies` (Active and Errors tabs), `about:config` → `network.trr.mode`, `about:networking#dns` (TRR column per host) | Policy sources as above. User choice is in `<profile>/prefs.js` as `user_pref("network.trr.mode", …)`. |

### 1.5 Refresh and restart behavior

**Chromium browsers.** `DnsOverHttpsMode` supports dynamic refresh [Official]. How quickly a change is noticed depends on the OS [Source]:

- **Linux:** directory watcher, so changes are picked up almost immediately.
- **macOS:** a watcher on `/Library/Managed Preferences/<login>/<domain>.plist` plus a reload every 15 minutes (`kReloadInterval = 15 min`).
- **Windows:** Group Policy change notifications (`RegisterGPNotification`) plus the same 15-minute reload. A raw `reg add` doesn't send a GP notification.

**What we should tell users:** after we change policy, click **Reload policies** in `chrome://policy` or restart the browser. Then use **Clear host cache** in `chrome://net-internals/#dns` and **Flush socket pools** in `chrome://net-internals/#sockets`. Google's Linux article simply says to restart [Official].

**Firefox:** restart is required.

### 1.6 Side effects to disclose

- Chrome, Edge, and Brave show "Managed by your organization" once policies are present [Official, Chrome Help "Check if your Chrome browser is managed"].
- The Secure DNS settings control becomes locked.
- Any machine-level Chrome policy, even an unrelated one, turns automatic DoH off unless `DnsOverHttpsMode` is set explicitly [Official blog; Source].
- Firefox: any active enterprise policy stops the default DoH rollout [Source].

### 1.7 What ItsAlwaysDNS should implement

| OS | Chromium browsers | Firefox |
|---|---|---|
| macOS | Generate and sign the profile from Section 1.3. `open` it, then guide the user to **System Settings > General > Device Management**. Detect with CFPreferences. If MDM-enrolled and `com.google.Chrome` is already managed, report and defer. Optional best-effort fallback: `defaults write` at Recommended level. | Prefer `sudo defaults write /Library/Preferences/org.mozilla.firefox` with `EnterprisePoliciesEnabled` and `DNSOverHTTPS__…`, or include it in the same profile. Use `Locked=true`. Offer `ExcludedDomains` with our routed suffixes as the alternative to `Enabled=false`. |
| Windows | `REG_SZ DnsOverHttpsMode=off` under each vendor's `HKLM\SOFTWARE\Policies\…` key. Don't overwrite existing values we didn't create. | `HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`: `Enabled=0` and `Locked=1` (DWORD), or an `ExcludedDomains\1..n` subkey (REG_SZ). |
| Linux | `/etc/{opt/chrome,opt/edge,brave,chromium}/policies/managed/itsalwaysdns.json` → `{"DnsOverHttpsMode":"off"}`, mode 0644, owned by root. Scan for conflicts first. | Merge into `/etc/firefox/policies/policies.json`. |

In all cases:

- Record what we wrote so we can undo exactly that.
- Show the "browser will appear managed" warning before applying.
- Prompt for a browser restart, or "Reload policies" for Chromium browsers.

**Other Chromium browsers (Vivaldi, Opera, Arc, and so on).** On macOS, non-Google Chromium builds read the app's base bundle ID [Source]. Windows keys and Linux paths are vendor-specific, so check each vendor's ADMX or docs. These are out of scope for v1.

---

## 2. macOS Local Network privacy (macOS 15 Sequoia and later)

The authoritative reference is Apple's **TN3179, "Understanding local network privacy"** (revision 2026-10-06), cited as [Official] below.

### 2.1 Basics

- Introduced on macOS in **macOS 15**; WWDC 2024 session 10123 [Official].
- macOS keeps **separate state per user account**.
- The privilege has three states: undetermined, allowed, denied. The alert appears on the first local-network operation, and the system "may deny the operation immediately, before the user has responded to the alert."
- Users manage it in **System Settings > Privacy & Security > Local Network** [Official, TN3179 and Apple Mac Help "Control access to your local network on Mac"]. An app only appears in that list after it has tried to access the local network.
- **"Device managers aren't able to configure local network privacy using MDM."** The PPPC `Services` dictionary has no Local Network key. Its keys are Accessibility, AddressBook, AppleEvents, …, `SystemPolicyNetworkVolumes`, … [Official, Apple Device Management reference]. `SystemPolicyNetworkVolumes` is about network *file* volumes, not Local Network.

### 2.2 What it covers, and what it doesn't [Official, TN3179]

- **Definition:** "A local network is an IP network associated with a broadcast-capable network interface. Such interfaces include Wi-Fi and Ethernet, but not cellular (WWAN) or VPN … Traffic to a local network address goes directly; it's not forwarded by a router."
- All multicast (`224.0.0.0/4`, `ff00::/8`) and `255.255.255.255` count as local.
- **Needs access:** outgoing TCP connect; UDP unicast, multicast, or broadcast send; connecting a UDP socket; receiving multicast or broadcast; all Bonjour register, browse, and resolve; resolving `.local` names.
- **Doesn't need access:** listening for and accepting TCP; receiving unicast UDP; resolving non-local names with the system resolver.
- **Exempt traffic:**
  - traffic to the device's DNS server, even if it's on the local network
  - traffic to a configured proxy on the local network
  - traffic from Safari, `WKWebView`, and `SFSafariViewController`
- **Network Extension providers** (packet tunnel, app proxy, DNS proxy) have local network access regardless of the container app's setting. This matters if ItsAlwaysDNS ever becomes an `NEDNSProxyProvider`.
- **Loopback** isn't on a broadcast-capable interface, so it's not local network traffic. That's an inference from the definition: TN3179 doesn't list loopback explicitly.

**What this means with GlobalProtect full tunnel:**

- Destinations routed through the VPN (`utun*`) are **not** local network, so Local Network privacy doesn't apply.
- Destinations on the directly attached Wi-Fi or Ethernet subnet **are** local. Examples: lab gear on the same LAN, a home NAS, or a lab subnet that overlaps the home LAN and so routes via `en0`.
- To check which applies, run `route -n get <ip>` and look at `interface:`.

### 2.3 Who is exempt [Official, TN3179]

macOS automatically allows:

- any daemon started by `launchd`
- any program running as root
- command-line tools run from Terminal or over SSH, including their child processes

The **`launchd` agent exception does not apply**. For an agent not installed through `SMAppService`, set `AssociatedBundleIdentifiers` so macOS can attribute it to the app.

**Responsible code:** when a helper performs the operation, macOS attributes it to the app that spawned it, uses that app's name and usage string in the alert, and records the decision for the whole app.

**Caveats:**

- Apple DTS has seen problems with daemons that change user ID, either through `UserName` in the plist or `setuid`. Quote: "In general, a `launchd` daemon shouldn't be troubled by local network privacy … associated with daemon that change their user ID" [Official, Apple Developer Forums thread 776552].
- Local Network privacy tracks identity by code signature and main-executable UUID. Ad-hoc signed or UUID-less binaries misbehave [Official]. Sign with an Apple-issued identity.

**Third-party terminals:** the exemption is described for Terminal and SSH. Tools run from app-hosted terminals such as Cursor or VS Code have been reported failing with "No route to host" while Terminal.app works, because the hosting app is the responsible code [Community, Cursor forum].

**For ItsAlwaysDNS:** run the resolver as a root LaunchDaemon and don't drop privileges with `UserName`. The tray app needs Local Network access, plus `NSLocalNetworkUsageDescription` in its Info.plist, only if it contacts LAN hosts itself.

### 2.4 How Chrome is affected

- Chrome's network stack runs in helper processes. macOS attributes them to Google Chrome, the responsible code [Official, general rule].
- Chrome's Info.plist declares a local-network usage string. In Chromium's string resources it reads: "This will allow you to select from available devices and display content on them." The wording is Cast-focused, so users may decline without realising it blocks LAN browsing [Source: `chromium_strings.grd` `IDS_LOCAL_NETWORK_ACCESS_PERMISSION_DESC`].
- Safari is exempt [Official]. "Safari works, Chrome doesn't" is therefore a strong hint.
- **Symptom:** after DNS resolves correctly, TCP connect fails with `EHOSTUNREACH` (errno 65, "No route to host"). Chromium maps `EHOSTUNREACH`, `EHOSTDOWN`, and `ENETUNREACH` to **`ERR_ADDRESS_UNREACHABLE` (-109)** [Source: `net_errors_posix.cc`]. A NetLog shows `TCP_CONNECT_ATTEMPT … os_error: 65` [Community, ezone.co.uk].
- Apple DTS confirms Local Network privacy "in some cases … will fail rather than block", and that routing can cause the same error [Official, forums thread 765513].
- **Known issues** [Community unless noted]:
  - Duplicate Chrome entries in the Local Network list, attributed to updates and reinstalls. Toggles appear to do nothing (macreports.com; ezone.co.uk).
  - Apple acknowledges "unexpected behavior … if they have multiple versions of the same app installed (FB15568200)" [Official]. Examples: Chrome plus Chrome Beta or Canary, or a stray copy in `~/Downloads`.
  - Permission is reported invalid after a reboot even though it shows as allowed. Console shows `… unsatisfied (Local network prohibited)`, and toggling off and on fixes it [Community, Apple Developer Forums 770594; Apple could not reproduce].
  - macOS 15.0 had several Local Network privacy bugs, fixed in 15.1 [Official].
  - Some reports say a separate "Google Chrome Helper (GPU)" entry also has to be allowed [Community, unverified].

### 2.5 Resetting [Official, TN3179]

- **macOS 27.2 and later:** System Settings > Privacy & Security > Local Network has **+/−** buttons. Select the app, click −, and it returns to "undetermined".
- **Earlier macOS:** "there's no way to reset your program's Local Network privilege (FB14944392)". Apple suggests a VM snapshot or a new user account.
- **Online "fixes"** (`sudo tccutil reset SystemPolicyNetworkVolumes`, `tccutil reset All com.google.Chrome`, Safe Mode plus reinstall) are [Community] and not Apple-supported. `SystemPolicyNetworkVolumes` controls a different privilege.
- **Practical sequence for users before 27.2:**
  1. Toggle Chrome off and then on.
  2. Quit Chrome completely: Cmd-Q, then check Activity Monitor for "Google Chrome Helper".
  3. Relaunch.
  4. Remove duplicate Chrome copies.
  5. Update macOS.

### 2.6 Admin workaround: exempt specific subnets (macOS 15.5+) [Official, TN3179]

The `com.apple.network.local-network` defaults `AllowedEthernetLocalNetworkAddresses` and `AllowedWiFiLocalNetworkAddresses` take arrays of CIDR strings. Addresses in those networks are treated "as if [they] were not a local network address. Every program can access that address."

```sh
sudo defaults write com.apple.network.local-network AllowedEthernetLocalNetworkAddresses -array "10.1.1.0/24"
sudo defaults write com.apple.network.local-network AllowedWiFiLocalNetworkAddresses    -array "10.1.1.0/24"
# A restart is required.
```

This applies system-wide to every app, so treat it as an opt-in, admin-level tool for directly attached lab subnets. It's not needed for VPN-routed destinations.

### 2.7 Chrome's own web-level restrictions: Private Network Access and Local Network Access

These are separate from the macOS setting. They control which **web pages** may send requests to private or loopback IPs.

- **Address spaces** [Official, developer.chrome.com/blog/local-network-access]:
  - **local:** RFC 1918 ranges, `169.254/16`, `fc00::/7`, `fe80::/10`
  - **loopback:** `127/8` and `::1`
  - **public:** everything else
- Classification uses the **resolved IP**, so an internal hostname that ItsAlwaysDNS resolves to `10.x` counts as local.
- **What's gated:** the first milestone gates *public → local or loopback* `fetch()`, subresources, and subframes. The opt-in flag arrived in Chrome 138 and the **permission prompt in Chrome 142**. WebSockets, WebTransport, and WebRTC weren't gated at launch.
- **What isn't:** top-level navigations aren't addressed, and local → local isn't covered yet [Official].

**Effect for developers typing internal URLs:** no effect. Typing `https://foo.lab.example` is a top-level navigation, and an internal page calling other internal hosts is local → local. It does matter when a **public** origin (a SaaS or cloud-hosted portal) calls internal or localhost endpoints. Expect a site permission prompt or a block.

**Policies** [Official, Chromium policy YAML; Edge mirrors them]:

| Policy | Versions | Purpose |
|---|---|---|
| `LocalNetworkAccessAllowedForUrls` / `…BlockedForUrls` | 139+ | Allow or block origins for Local Network Access checks |
| `LocalNetworkAllowedForUrls` / `LocalNetworkBlockedForUrls` | 146+ | New split permission for local destinations |
| `LoopbackNetworkAllowedForUrls` / `…BlockedForUrls` | 146+ | New split permission for loopback (local vs loopback split: [Community, Okta]; Edge docs) |
| `LocalNetworkAccessRestrictionsTemporaryOptOut` | 142–163 | Warnings only; temporary |
| `LocalNetworkAccessIpAddressSpaceOverrides` | 146+ | For example `100.64.0.0/10=public`; no dynamic refresh |
| `InsecurePrivateNetworkRequestsAllowed(ForUrls)`, `PrivateNetworkAccessRestrictionsEnabled` | ≤137 | **Removed.** These were the old Private Network Access policies. |
| `LocalNetworkAccessRestrictionsEnabled` | 138–144 | Deprecated |

Firefox has its own Local Network Access implementation (`network.lna.enabled=true`, `network.lna.blocking=true`, rollout tied to ETP Strict) [Source].

---

## 3. Developer guidance (ready to adapt)

> **Why internal sites might not load in your browser.** ItsAlwaysDNS sends lookups for internal domains (for example `*.lab.example`) to the right DNS server. Two things can get in the way: the browser's **Secure DNS** feature, which sends lookups to a public provider instead, and on macOS, the **Local Network** privacy permission. Here is how to check and fix both.

### A. Check and turn off Secure DNS

1. **Chrome:** open `chrome://settings/security` (or search Settings for "secure DNS"). Under **Use secure DNS**:
   - **Off** is what we want.
   - **On, with "OS default"** usually works, but can return public answers for names that exist both inside and outside the network.
   - **On, with a named provider** (Cloudflare, Google, custom) **breaks** internal names. Turn it off.

   **Edge:** `edge://settings/privacy` → Security → *Use secure DNS*. **Brave:** `brave://settings/security` → *Use secure DNS*.
2. **Firefox:** Settings → Privacy & Security → **DNS over HTTPS** → choose **Off**. Or keep it on and add your internal domains as exceptions under *Manage Exceptions*.
3. **Let ItsAlwaysDNS set it for you.** Choose **Disable browser Secure DNS** in the menu. On macOS, this opens a configuration profile:
   1. Go to **System Settings > General > Device Management**.
   2. Double-click **ItsAlwaysDNS: browser Secure DNS off** under *Downloaded*.
   3. Click **Install** and enter your password.

   On Windows and Linux, ItsAlwaysDNS writes the policy directly (an admin prompt appears).
4. **Confirm it took effect.** Open `chrome://policy` (or `edge://` / `brave://policy`), click **Reload policies**, and check that `DnsOverHttpsMode` shows **off**, Level **Mandatory**, Status **OK**. In Firefox, `about:policies` should list `DNSOverHTTPS`, and `about:config` should show `network.trr.mode = 5` (locked).
5. **Clear stale results.** In `chrome://net-internals/#dns` click **Clear host cache**. In `chrome://net-internals/#sockets` click **Flush socket pools**. Or just restart the browser. Firefox always needs a restart after a policy change.
6. **Expect the "Managed by your organization" label** in Chrome, Edge, and Brave. It's caused by this policy and nothing else is being monitored. To undo, use **Restore browser Secure DNS** in ItsAlwaysDNS, or remove the profile in System Settings > General > Device Management.

### B. Check whether the browser resolves the name like the system does

```sh
# What the system resolver returns (honors ItsAlwaysDNS routes)
dscacheutil -q host -a name foo.lab.example      # macOS
scutil --dns | grep -A3 lab.example              # macOS: per-domain resolvers
resolvectl query foo.lab.example                 # Linux (systemd-resolved)
Resolve-DnsName foo.lab.example                  # Windows PowerShell
```

Then compare with what the browser sees: `chrome://net-internals/#dns` (host lookup), or `about:networking#dns` in Firefox. If the browser gets a different address, or "not found" while the system resolves it, Secure DNS is still on.

### C. macOS: check the Local Network permission

Symptom: the page fails with **`ERR_ADDRESS_UNREACHABLE`** (or "No route to host") even though the name resolves to the right `10.x` or `192.168.x` address.

1. **Is the host even "local"?**
   ```sh
   route -n get 10.0.10.53 | grep interface
   ```
   - `utun…` means it goes through the VPN. macOS Local Network privacy **does not apply**, so look elsewhere: VPN routes, firewall, or the server.
   - `en0`, `en1`, or another Wi-Fi or Ethernet interface means it's on your directly attached network. Local Network privacy **applies**. Continue.
2. **Compare with tools that are exempt.**
   - In **Terminal.app** (not the VS Code or Cursor terminal), run `curl -v --connect-timeout 5 http://10.0.10.53/`. Terminal is always allowed.
   - Try the same URL in **Safari**, which is also exempt.

   If both work but Chrome doesn't, it's almost certainly the Local Network permission.
3. **Turn it on.** Go to **System Settings > Privacy & Security > Local Network** and turn on **Google Chrome**. If Chrome is listed more than once, turn on every Chrome entry. Then **quit Chrome completely** (Cmd-Q, and check Activity Monitor for leftover *Google Chrome Helper* processes) and reopen it. When macOS asks *"Allow Google Chrome to find devices on local networks?"*, click **Allow**. The prompt talks about casting, but it also controls access to LAN web servers.
4. **Still failing?**
   - Toggle the Chrome entry off and on.
   - Delete any extra copies of Chrome (old installs, a copy in Downloads, Beta or Canary you don't use). macOS can get confused by multiple copies.
   - Make sure you're on macOS 15.1 or later.
   - **macOS 27.2 and later:** select Chrome in the Local Network list, click **−** to reset it, and reopen Chrome to get a fresh prompt.
   - **Earlier versions:** Apple provides no reset. Avoid internet "fixes" that use `tccutil`, because they target unrelated permissions.
5. **Optional diagnostics.** While reproducing, run:
   ```sh
   log stream --style compact --predicate 'eventMessage CONTAINS[c] "Local network prohibited"'
   ```
   A matching line means macOS blocked the connection. You can also capture `chrome://net-export` and look for `TCP_CONNECT_ATTEMPT` with `os_error: 65`.
6. **Managed Macs:** IT can't pre-approve this permission through MDM (Apple doesn't support it), so each user must allow it once. Admins on macOS 15.5+ can exempt specific lab subnets for all apps with the `com.apple.network.local-network` defaults in Section 2.6. That requires a restart.

### D. Internal pages called from public sites

If an **internet-hosted** page (for example a cloud dashboard) calls your internal or `localhost` services, Chrome 142+ asks a separate site-level **Local Network Access** permission, shown in the address bar. Allow it for that site. Admins can pre-allow origins with `LocalNetworkAccessAllowedForUrls`, or with `LocalNetworkAllowedForUrls` and `LoopbackNetworkAllowedForUrls` on Chrome 146+. Opening internal sites directly isn't affected.

---

## Sources

**Google / Chromium (official)**

- Chrome Enterprise policy list:
  - https://chromeenterprise.google/policies/#DnsOverHttpsMode
  - https://chromeenterprise.google/policies/#DnsOverHttpsTemplates
  - https://chromeenterprise.google/policies/#BuiltInDnsClientEnabled
  - https://chromeenterprise.google/policies/#LocalNetworkAccessAllowedForUrls
- Policy definitions (the source of the list above):
  - https://github.com/chromium/chromium/tree/main/components/policy/resources/templates/policy_definitions (`Miscellaneous/DnsOverHttpsMode.yaml`, `DnsOverHttpsTemplates.yaml`, `BuiltInDnsClientEnabled.yaml`)
  - `Network/DnsOverHttpsExcludedDomains.yaml`
  - `LocalNetworkAccessSettings/*.yaml`
  - `PrivateNetworkRequestSettings/*.yaml`
- Chromium Blog, "A safer and more private browsing experience with Secure DNS" (2020-05-19): https://blog.chromium.org/2020/05/a-safer-and-more-private-browsing-DoH.html
- Chromium Mac quick start (`defaults write` = recommended level): https://www.chromium.org/administrators/mac-quick-start/
- Chromium Linux quick start: https://www.chromium.org/administrators/linux-quick-start/
- Chrome Browser quick start (Linux): https://support.google.com/chrome/a/answer/9027408
- Chrome Browser quick start (Mac): https://support.google.com/chrome/a/answer/9020077
- Set Chrome browser policies on managed PCs: https://support.google.com/chrome/a/answer/187202
- Stop managing Chrome browsers (manual file locations): https://support.google.com/chrome/a/answer/9844476
- Check if your Chrome browser is managed: https://support.google.com/chrome/answer/9281740
- New permission prompt for Local Network Access: https://developer.chrome.com/blog/local-network-access

**Chromium source [Source]** (https://github.com/chromium/chromium, `main`, October 2026)

- `chrome/browser/net/stub_resolver_config_reader.cc` (managed or parental-control DoH disable)
- `net/dns/dns_client.cc` (upgrade logic, unhandled options)
- `net/dns/dns_config_watcher_mac.cc`, `net/dns/dns_config_service_win.cc`, `net/dns/dns_config_service_linux.cc`
- `net/base/features.cc` (`kAsyncDns` defaults)
- `components/policy/core/common/policy_loader_mac.mm`, `preferences_mac.mm`, `policy_loader_win.cc`, `async_policy_loader.cc`
- `chrome/browser/policy/chrome_browser_policy_connector.cc` (Chrome Mac domain fixed to `com.google.Chrome`)
- `components/policy/tools/template_writers/writer_configuration.py`, `components/policy/tools/generate_policy_source.py`
- `chrome/common/pref_names.h`, `net/base/net_errors_posix.cc`, `chrome/app/chromium_strings.grd`

**Microsoft (official)**

- DnsOverHttpsMode: https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/dnsoverhttpsmode
- Configure Microsoft Edge on macOS: https://learn.microsoft.com/en-us/deployedge/configure-microsoft-edge-on-mac
- Edge Linux path (community Q&A): https://learn.microsoft.com/en-gb/answers/questions/2005942/configure-trusted-websites-for-microsoft-edge-on-l

**Brave**

- Group Policy (official; fetch was blocked by Cloudflare, content seen through search excerpts): https://support.brave.app/hc/en-us/articles/360039248271-Group-Policy
- `brave-core` `chromium_src/components/policy/tools/template_writers/writer_configuration.py` and `app/theme/brave/BRANDING` [Source]: https://github.com/brave/brave-core

**Mozilla**

- DNSOverHTTPS policy: https://firefox-admin-docs.mozilla.org/reference/policies/dnsoverhttps/ (source: https://github.com/mozilla/enterprise-admin-reference)
- Configuring policies (policies.json locations, Flatpak): https://firefox-admin-docs.mozilla.org/guides/policies-configuration/
- macOS policy README: https://github.com/mozilla/policy-templates/blob/master/mac/README.md
- Canary domain use-application-dns.net: https://support.mozilla.org/en-US/kb/canary-domain-use-application-dnsnet
- Firefox 87 merge of GPO and policies.json (SUMO thread): https://support.mozilla.org/bm/questions/1356632
- Firefox source [Source] (https://github.com/mozilla-firefox/firefox): `browser/components/enterprisepolicies/Policies.sys.mjs`, `toolkit/components/enterprisepolicies/EnterprisePoliciesParent.sys.mjs`, `macOSPoliciesParser.sys.mjs`, `toolkit/components/doh/DoHHeuristics.sys.mjs`, `DoHController.sys.mjs`, `modules/libpref/init/StaticPrefList.yaml`, `all.js`, `netwerk/system/mac/nsNetworkLinkService.mm`

**Apple (official)**

- TN3179, Understanding local network privacy: https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy
- Control access to your local network on Mac: https://support.apple.com/guide/mac-help/mchla4f49138/mac
- Use configuration profiles on Mac: https://support.apple.com/guide/mac-help/mh35561/mac
- What's new for enterprise in macOS Sequoia (Profiles → Device Management): https://support.apple.com/en-us/121011
- ManagedPreferences payload: https://developer.apple.com/documentation/devicemanagement/managedpreferences
- PPPC Services keys: https://developer.apple.com/documentation/devicemanagement/privacypreferencespolicycontrol/services-data.dictionary
- Developer Forums:
  - https://developer.apple.com/forums/thread/776552 (daemons and UID changes)
  - https://developer.apple.com/forums/thread/765513 ("No route to host")
  - https://developer.apple.com/forums/thread/770594 (permission lost after reboot)
  - https://developer.apple.com/forums/thread/658667 (profiles CLI on Big Sur)
  - https://developer.apple.com/forums/thread/715220 (App Management)

**Community (unverified)**

- NetBird, macOS Managed Preferences cleared at boot on Macs without MDM: https://docs.netbird.io/manage/peers/mdm-deployment/macos-mdm-policy
- macReports, duplicate Chrome entries in the Local Network list: https://macreports.com/macos-sequoia-bug-chrome-fills-local-network-settings-with-duplicates-and-breaks-network-access-fix/
- ezone, Chrome LAN failure diagnosis (NetLog `os_error 65`): https://www.ezone.co.uk/blog/chrome-local-network-permission-on-macos.html
- Cursor forum, integrated terminal blocked from the LAN: https://forum.cursor.com/t/integrated-terminal-cannot-access-local-network-devices-on-macos-missing-nslocalnetworkusagedescription/159016
- Okta, Chrome 146 Local Network vs Loopback permissions: https://support.okta.com/help/s/article/configure-chrome-to-suppress-the-local-network-access-prompt-for-okta-fastpass
- Snapcraft forum, Chromium snap policies: https://forum.snapcraft.io/t/chromium-policies/19376
- Jamf community, conflicting profiles: https://community.jamf.com/general-discussions-2/two-config-profiles-at-once-will-they-conflict-34891
