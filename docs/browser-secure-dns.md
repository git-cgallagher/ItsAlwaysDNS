# Browser Secure DNS and ItsAlwaysDNS

ItsAlwaysDNS sends lookups for internal domains (for example `*.lab.example`) to the right DNS server. It does this through your operating system's resolver. Browsers with **Secure DNS** (DNS-over-HTTPS, "DoH") switched on skip the system resolver and send lookups straight to a public provider such as Cloudflare or Google, so ItsAlwaysDNS never sees them and internal names fail.

This page explains how to check the setting, how to let ItsAlwaysDNS turn it off for you, and how to confirm it worked.

On a Mac, a page that fails with `ERR_ADDRESS_UNREACHABLE` even though the name resolves has a different cause. See [macos-local-network.md](macos-local-network.md).

## Symptoms

- `ERR_NAME_NOT_RESOLVED` or `DNS_PROBE_FINISHED_NXDOMAIN` for an internal name that works in a terminal (`ping`, `curl`, `nslookup`).
- The browser reaches the *public* version of a name that also exists inside the network.
- It works in one browser and not another.

## 1. Check the browser's own setting

| Browser | Where | What you want |
|---|---|---|
| Chrome | `chrome://settings/security` > **Use secure DNS** | **Off** |
| Edge | `edge://settings/privacy` > Security > **Use secure DNS to specify how to look up the network address for websites** | **Off** |
| Brave | `brave://settings/security` > **Use secure DNS** | **Off** |
| Firefox | Settings > Privacy & Security > **DNS over HTTPS** | **Off**, or keep it on and add your internal domains under **Manage Exceptions** |

In the Chromium browsers:

- **On with a named provider** (Cloudflare, Google, a custom URL) **breaks** internal names. Turn it off.
- **On with "OS default"** (or "your current service provider") usually works. It can still return public answers for names that exist both inside and outside the network.

If the switch is greyed out with a building icon, a policy controls it. See "If your organization already manages the browser" below.

## 2. Let ItsAlwaysDNS turn it off

Choose **Disable browser Secure DNS** in the ItsAlwaysDNS menu or dashboard, or set this in the config:

```toml
[browsers]
secure_dns = "disable"     # "unmanaged" (the default) leaves browsers alone
browsers = ["chrome", "edge", "brave", "chromium", "firefox"]
disable_builtin_dns_client = false   # optional, see "Advanced" below
```

ItsAlwaysDNS writes a machine-wide browser **policy**. Writing machine policy needs administrator rights. The ItsAlwaysDNS service already has them; from the command line, use an elevated prompt (Windows) or `sudo` (macOS, Linux).

### What gets written

| OS | Chrome, Edge, Brave, Chromium | Firefox |
|---|---|---|
| Windows | `DnsOverHttpsMode = "off"` (REG_SZ) under `HKLM\SOFTWARE\Policies\Google\Chrome`, `...\Microsoft\Edge`, `...\BraveSoftware\Brave`, `...\Chromium` | `HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`: `Enabled = 0`, `Locked = 1` (DWORD) |
| macOS | A configuration profile, **"ItsAlwaysDNS: browser Secure DNS off"**, that you approve once (see below). Until then, a weaker fallback in `/Library/Preferences/<browser>.plist` | `/Library/Preferences/org.mozilla.firefox`: `EnterprisePoliciesEnabled`, `DNSOverHTTPS__Enabled = false`, `DNSOverHTTPS__Locked = true` |
| Linux | `itsalwaysdns.json` containing `{"DnsOverHttpsMode": "off"}` in `/etc/opt/chrome/policies/managed/`, `/etc/opt/edge/policies/managed/`, `/etc/brave/policies/managed/`, `/etc/chromium/policies/managed/` (and `/etc/chromium-browser/policies/managed/` on Ubuntu) | `DNSOverHTTPS` merged into `/etc/firefox/policies/policies.json`. Your other policies stay as they are, and an existing file is first saved as `policies.json.itsalwaysdns-backup`. If the file doesn't exist yet, it starts as a copy of the policies Firefox's install directory provides (`distribution/policies.json`), because Firefox stops reading those once the `/etc` file exists |

ItsAlwaysDNS records everything it writes. Windows keeps the record under `HKLM\SOFTWARE\ItsAlwaysDNS\BrowserPolicies`; macOS and Linux keep it in `browser-policies.json` in the ItsAlwaysDNS state directory. That way, **Restore** removes exactly what ItsAlwaysDNS added and nothing else.

### macOS: approve the profile

macOS doesn't let any program install a configuration profile silently. ItsAlwaysDNS saves it as `/Library/Application Support/ItsAlwaysDNS/ItsAlwaysDNS-SecureDNS.mobileconfig` and you finish the job:

1. As your normal user (not with `sudo`), run:
   ```sh
   open "/Library/Application Support/ItsAlwaysDNS/ItsAlwaysDNS-SecureDNS.mobileconfig"
   ```
   macOS says the profile was downloaded.
2. Open **System Settings > General > Device Management**.
3. Under **Downloaded**, double-click **ItsAlwaysDNS: browser Secure DNS off**.
4. Click **Install** and enter your password.

The profile is unsigned, so System Settings shows it as **Unverified**. That's expected.

Until you approve it, ItsAlwaysDNS also sets `DnsOverHttpsMode = off` in `/Library/Preferences/<browser>.plist`. Chrome treats that as a **Recommended** policy: a default that you can still override in settings. The ItsAlwaysDNS status shows this as `off (recommended)`. Once the profile is installed, the status shows `off (policy)`.

If you later change the browser list or options, ItsAlwaysDNS updates the file and asks you to install it again. Installing the new version replaces the old one.

Firefox doesn't need the profile. Mozilla officially supports the preferences file ItsAlwaysDNS writes for it.

## 3. Confirm it took effect

**Chrome, Edge, Brave, Chromium:**

1. Open `chrome://policy` (`edge://policy`, `brave://policy`).
2. Click **Reload policies**. Windows browsers otherwise pick up a registry change within 15 minutes.
3. Find **DnsOverHttpsMode** and check:
   - **Policy value:** `off`
   - **Applies to:** Machine
   - **Level:** Mandatory. On a Mac before the profile is approved, this reads **Recommended**.
   - **Status:** OK
4. `chrome://settings/security` now shows **Use secure DNS** switched off and locked.

**Firefox:**

1. Quit and reopen Firefox. It reads policies only at startup.
2. `about:policies` lists **DNSOverHTTPS** on the Active tab, and nothing on the Errors tab.
3. `about:config` shows `network.trr.mode` = `5`, with a lock icon.

## 4. Clear stale results

Browsers cache lookups, including wrong ones.

- Chrome, Edge, Brave: open `chrome://net-internals/#dns` and click **Clear host cache**, then `chrome://net-internals/#sockets` and click **Flush socket pools**. Or just restart the browser.
- Firefox: restart it, or use **Clear DNS cache** in `about:networking#dns`.

## 5. Check the browser resolves names like the system does

What the system resolver (and so ItsAlwaysDNS) returns:

```sh
dscacheutil -q host -a name foo.lab.example      # macOS
scutil --dns | grep -A3 lab.example              # macOS: per-domain resolvers
resolvectl query foo.lab.example                 # Linux (systemd-resolved)
Resolve-DnsName foo.lab.example                  # Windows PowerShell
```

What the browser sees: `chrome://net-internals/#dns` (Host resolver), or `about:networking#dns` in Firefox.

If the browser gets a different address, or "not found" while the system resolves the name, Secure DNS is still on. Go back to step 3. If both agree and the page still fails, DNS isn't the problem. On a Mac, see [macos-local-network.md](macos-local-network.md).

## "Managed by your organization"

After the policy is applied, Chrome, Edge and Brave show **Managed by your organization** in the menu and settings. Any machine-level policy causes that label. It's this policy, and nothing else is being monitored or collected. The Secure DNS switch also becomes locked.

## Undo

Choose **Restore browser Secure DNS** in ItsAlwaysDNS. It removes only the values ItsAlwaysDNS wrote, and only if they still hold what it wrote. Anything you or IT changed afterwards is left alone, and the result tells you so.

- **macOS:** the profile is removed too. If that fails, remove it yourself: **System Settings > General > Device Management**, select **ItsAlwaysDNS: browser Secure DNS off**, click the **minus (-)** button.
- **Linux:** if ItsAlwaysDNS created `/etc/firefox/policies/policies.json`, it deletes the file again.
- Restart Firefox, and reload policies or restart the Chromium browsers.

Setting `secure_dns = "unmanaged"` in the config doesn't undo anything. It only stops ItsAlwaysDNS from applying the policy.

## If your organization already manages the browser

ItsAlwaysDNS never overrides or removes a policy someone else set, whether Group Policy, Intune, an MDM profile, or a file an admin placed in `/etc`.

- If the existing value is already `off`, nothing needs doing.
- If it's `automatic` or `secure`, ItsAlwaysDNS leaves that browser alone and reports it. Ask IT to set `DnsOverHttpsMode` to `off`, or to add your internal domains to their DNS setup.

On a managed Mac, check enrollment with `profiles status -type enrollment`. `chrome://policy` shows each value's **Source** (Platform or Cloud) so you can see who set it.

## Firefox: keep Secure DNS but skip internal domains

Firefox can keep DoH for everything else and send chosen domains to the system resolver (its `DNSOverHTTPS.ExcludedDomains` policy). A domain covers its subdomains too, so `lab.example` also covers `foo.lab.example`. When ItsAlwaysDNS uses this mode instead of turning DoH off, the exception list is locked, and it replaces any exceptions you added yourself under **Manage Exceptions**.

To do it by hand, go to Settings > Privacy & Security > DNS over HTTPS > **Manage Exceptions** and add each internal domain.

Desktop Chrome, Edge and Brave have no per-domain equivalent; there, Secure DNS has to be off.

## Linux: Snap and Flatpak

- **Snap** Chromium and Firefox read the `/etc` locations above.
- **Flatpak** builds can't see `/etc`, so the policy doesn't reach them. The ItsAlwaysDNS status notes when it finds a Flatpak browser. Turn Secure DNS off in that browser's settings, or install the distribution package instead.

## Internal pages called from public websites

Chrome 142 and later ask for a separate **Local Network Access** permission when a page on the **public internet** (a SaaS dashboard, a cloud portal) tries to call an internal or `localhost` address. The prompt appears in the address bar. Allow it for that site. IT can pre-allow sites with the `LocalNetworkAccessAllowedForUrls` policy, or `LocalNetworkAllowedForUrls` and `LoopbackNetworkAllowedForUrls` on Chrome 146 and later.

Typing an internal address such as `https://foo.lab.example` directly is **not** affected by this prompt. Neither are internal pages calling other internal hosts. This permission has nothing to do with Secure DNS or with macOS's own Local Network setting.

## Advanced: `disable_builtin_dns_client`

`disable_builtin_dns_client = true` also sets the Chromium policy `BuiltInDnsClientEnabled = false`, so the browser asks the operating system for every non-DoH lookup instead of using its own DNS client. ItsAlwaysDNS works without it. Chrome already falls back to the operating system when it sees per-domain DNS configuration. Use it only when troubleshooting.
