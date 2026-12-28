# First run on a GlobalProtect Mac (validation checklist)

The macOS interception code (pf redirect, original-destination lookup, supplemental resolvers, guardian) compiles and is unit-tested. It has **not yet run on a real Mac with GlobalProtect**. Use this checklist the first time. Each step says what "good" looks like and what to capture if it isn't.

Safety net throughout:
- `sudo itsalwaysdns panic` removes every redirection and keeps the daemon paused until `itsalwaysdns resume`.
- `sudo itsalwaysdns uninstall` removes the service.
- If the daemon dies, the guardian also removes the redirection on its own.

## 1. Build
```bash
bash scripts/build-macos.sh   # installs the Xcode command-line tools and Rust if missing
```
Good: `dist/ItsAlwaysDNS-macos.zip` and `dist/ItsAlwaysDNS/itsalwaysdns` exist.

## 2. Baseline diagnosis (before installing)
```bash
sudo dist/ItsAlwaysDNS/itsalwaysdns doctor -v --test-domain <one of your lab zones> > doctor-before.txt
```
- The first section, "Classification", says how this Mac's GlobalProtect handles DNS (`GP_SCOPED`, `GP_LEGACY`, …).
- "Live lookups" shows whether a lab-name lookup ever leaves as a normal DNS packet.
- "Port 53 is hijacked" (`DNS_HIJACK`) means a program, typically GlobalProtect's DNS proxy with Prisma Access, answers every port-53 query on the Mac, ItsAlwaysDNS's own included. **Don't install in `auto`/`pf` mode**: the daemon now refuses pf there, but read the `DNS_HIJACK` row in `docs/macos.md` first. You can check by hand without root: `dig +time=2 @198.51.100.7 www.apple.com` must time out.
- If the classification says `GP_INPROCESS?`, pf can't help on this Mac. Read the "If GlobalProtect handles DNS in-process" part of `docs/macos.md` before going further.

## 3. Install and configure
```bash
sudo dist/ItsAlwaysDNS/itsalwaysdns install
sudo nano "/Library/Application Support/ItsAlwaysDNS/config.toml"
```
1. Replace the `lab.example` / `staging.example` placeholders with your real zones and DNS servers. Domains the VPN's DNS already resolves can stay on that path with `action = "bypass"` (see `corp.example`).
2. Save. The daemon reloads by itself within about 5 seconds.

Good: a green dot appears in the menu bar. Its submenus show each server **Reachable: yes** and **Resolves: yes**.

## 4. Verify
```bash
itsalwaysdns status                                     # self-test: passed, layers ● pf ● supplemental
itsalwaysdns query <host in a lab zone>                 # rule + upstream + answer
dscacheutil -q host -a name <host in a lab zone>        # the path apps use: must return the lab IP
curl -sI http://<host in a lab zone>/ | head -1         # a real app
dscacheutil -q host -a name www.apple.com               # everything else still works (bypass)
```
If something is wrong, capture:
```bash
sudo itsalwaysdns doctor -v > doctor-after.txt
itsalwaysdns log -n 50 > log.txt
sudo pfctl -a com.apple/itsalwaysdns -sr; sudo pfctl -a com.apple/itsalwaysdns -sn
sudo pfctl -ss | grep 53535
tail -100 /Library/Logs/ItsAlwaysDNS/daemon.log
```

## 5. Resilience
Work through each scenario, checking `itsalwaysdns status` and a lab lookup after each one:
- Disconnect and reconnect GlobalProtect. Expect recovery within 5 to 15 seconds.
- Switch Wi-Fi networks, then sleep and wake.
- Run `sudo pfctl -d` (disables pf). The watchdog should re-enable it within 5 seconds.
- Run `sudo pfctl -f /etc/pf.conf`. The anchor survives, or is reloaded within 5 seconds.
- Run `sudo killall -9 itsalwaysdns`.
  - DNS must keep working the whole time: the guardian removes the pf rules.
  - launchd restarts the daemon about 10 seconds later.
  - `cat /Library/Logs/ItsAlwaysDNS/guardian.log` should show the cleanup.
- Pause from the menu bar for 15 minutes, check that lookups bypass, then Resume.

## 6. Browsers
```bash
sudo itsalwaysdns browser status
sudo itsalwaysdns browser disable        # writes the Firefox policy and a profile for the Chromium family
open "/Library/Application Support/ItsAlwaysDNS/ItsAlwaysDNS-SecureDNS.mobileconfig"
```
1. Approve the profile in System Settings → General → Device Management.
2. In Chrome, open `chrome://policy` and confirm `DnsOverHttpsMode = off`.

## 7. Remove (if needed)
```bash
sudo itsalwaysdns uninstall      # keeps the config
```

## Gotchas learned on the first real run (macOS 26.5, GlobalProtect 6.2.4)
- **GlobalProtect's system extension must be approved** for the real test. Unapproved (`systemextensionsctl list` shows `activated waiting for user`), GlobalProtect runs in legacy mode and `doctor` says `GP_LEGACY`.
- **With the extension approved and Prisma Access, every port-53 flow was hijacked**, from every process, to any address (even `198.51.100.7`). The daemon's forwards were captured and re-sent by GlobalProtect, pf handed them back, and the loop exhausted file descriptors and broke all DNS. The daemon now detects this (`DNS_HIJACK`) and refuses pf; see `docs/macos.md`.
- **`dscacheutil` takes 30 seconds** for many names under GlobalProtect's DNS proxy: the A answer arrives in ~50 ms, but no AAAA query ever leaves. That is GlobalProtect, not ItsAlwaysDNS; allow for it before blaming the daemon.
- pktap truncates process names to 16 characters, so GlobalProtect's extension appears as `com.paloaltonetw`.
- `doctor` classifies a Mac with GlobalProtect installed but disconnected as `UNKNOWN`.
- `doctor`'s 10-second capture once came back empty under GlobalProtect. A longer manual capture (`sudo tcpdump -n -k INPD -i pktap,all port 53`) did see the lab lookup.
- The hijack guard, the pf suspension and the lasting `panic` have tests but haven't been checked live. On the next install, run `doctor` first and keep `sudo itsalwaysdns panic` ready.
- `sudo` has no terminal in agent shells: run the sudo steps in Terminal.

## What to send back if it misbehaves
`doctor-before.txt`, `doctor-after.txt`, `log.txt`, the pf output above, and the last 100 lines of `daemon.log`. Those show which layer failed and why.
