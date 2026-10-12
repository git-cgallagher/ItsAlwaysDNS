# macOS Local Network permission

Since macOS 15 (Sequoia), every app needs the **Local Network** permission before it can connect to devices on your own Wi-Fi or Ethernet network. If a browser doesn't have it, internal sites fail **even though DNS works**. ItsAlwaysDNS can't fix this for you; this page shows how to tell whether it's the cause, and how to fix it.

If the browser can't resolve the name at all (`ERR_NAME_NOT_RESOLVED`), that's a DNS problem. See [browser-secure-dns.md](browser-secure-dns.md) instead.

## The symptom

- Chrome, Edge or Brave show **`ERR_ADDRESS_UNREACHABLE`** ("This site can't be reached ... address unreachable").
- Other tools say **"No route to host"**.
- The name resolves to the right address (for example `10.0.10.53` or `192.168.1.20`), but the connection fails.
- **Safari works and Chrome doesn't.** That's a strong hint, because Safari is exempt from this permission.

## Step 1: is the host on your local network at all?

The permission only covers addresses reached **directly** through Wi-Fi or Ethernet. Traffic that goes through a VPN tunnel isn't "local network" to macOS, so the permission never applies to it.

Ask macOS which interface it uses to reach the address:

```sh
route -n get 10.0.10.53 | grep interface
```

- **`interface: utun4`** (any `utun...`): the address is reached through the VPN (for example GlobalProtect in full-tunnel mode). Local Network privacy **does not apply**. Look elsewhere: VPN routes, a firewall, or the server itself.
- **`interface: en0`** (or another `en...`): the address is on your directly attached Wi-Fi or Ethernet network. Local Network privacy **applies**. Continue below.

Lab gear on the same LAN, a home NAS, and a lab subnet that overlaps your home network all go through `en0`.

## Step 2: compare with tools that are always allowed

macOS always allows Terminal and Safari, so they make a good comparison.

1. Open **Terminal.app**. The terminal built into VS Code, Cursor or another editor doesn't count, because macOS judges it by the editor's own permission. Then run:
   ```sh
   curl -v --connect-timeout 5 http://10.0.10.53/
   ```
2. Open the same URL in **Safari**.

If both work but Chrome doesn't, it's almost certainly Chrome's Local Network permission.

## Step 3: turn the permission on

1. Open **System Settings > Privacy & Security > Local Network**.
2. Turn on **Google Chrome** (or Microsoft Edge, Brave Browser, your editor...). If Chrome appears more than once, turn on **every** entry.
3. **Quit Chrome completely:** press Cmd-Q, then check Activity Monitor for leftover **Google Chrome Helper** processes and quit them too.
4. Reopen Chrome. If macOS asks **"Allow Google Chrome to find devices on local networks?"**, click **Allow**. The wording talks about casting to devices, but the same permission also controls access to web servers on your network.

An app appears in the list only after it has tried to reach the local network once.

## Step 4: still failing?

- Toggle the browser's entry off and on again, then quit and reopen the browser.
- Delete extra copies of the browser: old installs, a copy in Downloads, Beta or Canary builds you don't use. Several copies of the same app confuse macOS.
- Update macOS. macOS 15.0 had several bugs here that were fixed in 15.1.
- **macOS 27.2 and later:** select the browser in the Local Network list and click the **minus (-)** button to reset it. Reopen the browser to get a fresh prompt.
- **Earlier macOS versions:** Apple provides no way to reset the decision. Avoid "fixes" found online that use `tccutil`; they reset unrelated permissions.

## Step 5: optional diagnostics

While you reproduce the failure, watch for macOS blocking the connection:

```sh
log stream --style compact --predicate 'eventMessage CONTAINS[c] "Local network prohibited"'
```

A matching line confirms it. You can also record `chrome://net-export` and look for `TCP_CONNECT_ATTEMPT` with `os_error: 65` ("No route to host").

## Managed Macs

- Your IT department **can't** pre-approve this permission through MDM; Apple doesn't support that. Each user has to allow it once.
- On macOS 15.5 and later, an administrator can exempt specific directly attached subnets for **every** app. A restart is required afterwards:
  ```sh
  sudo defaults write com.apple.network.local-network AllowedEthernetLocalNetworkAddresses -array "10.1.1.0/24"
  sudo defaults write com.apple.network.local-network AllowedWiFiLocalNetworkAddresses    -array "10.1.1.0/24"
  ```
  This affects all apps, so use it only for lab subnets you trust. VPN-routed subnets don't need it.

## What about ItsAlwaysDNS itself?

The ItsAlwaysDNS service runs as a root `launchd` daemon. macOS always exempts those, so DNS forwarding to a lab server on your LAN isn't blocked. Queries to the DNS server your Mac is configured to use are also exempt. The permission only affects the apps that then connect to the hosts, such as your browser.

## Not to be confused with Chrome's "Local Network Access" prompt

Chrome 142 and later have their own, unrelated **Local Network Access** site permission. It appears in the address bar when a page on the **public internet** tries to reach an internal or `localhost` address. Typing an internal address such as `https://foo.lab.example` directly isn't affected, and neither are internal pages calling other internal hosts. See the last sections of [browser-secure-dns.md](browser-secure-dns.md).
