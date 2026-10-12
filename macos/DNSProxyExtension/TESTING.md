# Testing the DNS-proxy extension with GlobalProtect

This answers two questions on a Mac where `sudo itsalwaysdns doctor` says `GP_INPROCESS?`:
1. Does a lab-domain lookup through the normal resolver (`dscacheutil`) get answered by ItsAlwaysDNS once this extension is enabled?
2. Does GlobalProtect's own DNS proxy deregister ours, or do both run?

Record results in the table at the end and keep the log files. They decide whether this route is worth finishing, or whether to go with Prisma Access "Resolve Internal Domains".

Placeholders below:
- `lab.example`: one of your lab zones.
- `$APP`: `"/Applications/ItsAlwaysDNS Proxy.app/Contents/MacOS/ItsAlwaysDNSProxy"`.

## 0. Before you start
- ItsAlwaysDNS daemon installed, with a rule for `lab.example`. Check with `itsalwaysdns status` and `itsalwaysdns query db.lab.example`.
- `grep -n 53536 /Library/Logs/ItsAlwaysDNS/daemon.log` shows `listening for DNS-proxy flows on 127.0.0.1:53536`.
- The daemon's code-signing identifier is in the bypass list: `codesign -dv "/Library/Application Support/ItsAlwaysDNS/bin/itsalwaysdns" 2>&1 | grep Identifier`. The default list covers `itsalwaysdns` and `com.itsalwaysdns.daemon`. Otherwise enable with `--bypass <identifier>`.
- GlobalProtect connected, full tunnel.
- The extension built, installed and activated (README §2–3), with the **proxy still disabled**: `$APP disable`.
- Note `sw_vers -productVersion` and the GlobalProtect version.

## 1. Baseline (extension disabled)
```bash
sudo itsalwaysdns doctor -v --test-domain lab.example > doctor-baseline.txt
dscacheutil -q host -a name db.lab.example            # expected to fail or return the wrong answer
```
Note GlobalProtect's DNS proxy state:
```bash
log show --last 30m --predicate 'process == "nesessionmanager"' | grep -iE "dns ?proxy|NESMDNSProxy" | tail -20
```

## 2. Start capturing (leave running in separate terminals)
```bash
# A: Network Extension session manager, which logs (de)registration of DNS proxy sessions
log stream --style compact --predicate 'process == "nesessionmanager" OR process == "nehelper"' \
  | grep -iE "dns ?proxy|NESMDNSProxy|deregister|register|stop" | tee ne.log

# B: our extension (start, stop reason, daemon reachability, per-flow debug lines)
log stream --style compact --level debug --predicate 'subsystem == "com.itsalwaysdns.dnsproxy"' | tee ours.log

# C: mDNSResponder's view (scoping, and "NEDNSProxy state update -- running:")
log stream --style compact --predicate 'process == "mDNSResponder" AND (eventMessage CONTAINS "NEDNSProxy" OR eventMessage CONTAINS "GetServerForQuestion")' | tee mdns.log
```

## 3. Enable our proxy
```bash
$APP enable          # macOS asks to allow the proxy configuration the first time
sleep 10; $APP status
```
- **ours.log:** expect `started with settings from providerConfiguration` (or `defaults (…)`: note which) and `daemon reachable at 127.0.0.1:53536`.
- **ne.log:** what happened to the *other* DNS proxy session?
  - Both registered and nothing stopped: both are running.
  - `Deregister DNS Proxy Session` or a stop for GlobalProtect's session: we replaced it. Check GlobalProtect's split DNS and app split tunnel still work (step 5).
  - Our extension stopped soon after starting: ours.log shows `stopping: reason N (…)`. **Reason 9 (`configurationDisabled`) or 11 (`superceded`) means we were deregistered.**
- **mdns.log:** `NEDNSProxy state update -- running: 1`.

## 4. The lookup
```bash
for i in 1 2 3; do dscacheutil -q host -a name "x$RANDOM.lab.example"; done
dscacheutil -q host -a name db.lab.example
itsalwaysdns log -w -n 20
```
Pass: `db.lab.example` returns the lab IP. The log shows those names with your lab rule and `[from pid N (dns-proxy), asked <server>]`.

Who asked? Compare each pid N with GlobalProtect's extension, `pgrep -lf GlobalProtect.client.extension`. `dscacheutil` exits at once, so `ps -p N` showing nothing usually means the lookup command itself:

| `client` pid is… | Meaning |
|---|---|
| `dscacheutil`, or the app that looked up | We got the app's flow directly: ours ran first, or GlobalProtect's proxy passed it on untouched |
| GlobalProtect's extension (`com.paloaltonetworks.GlobalProtect.client.extension`) | GlobalProtect's proxy ran first and re-sent the query through a socket. Routing by name still works |
| no log entry, lookup failed | GlobalProtect answered in-process before us, or ours isn't running (check ours.log) |

## 5. Nothing else broke
```bash
dscacheutil -q host -a name www.apple.com                 # public names (bypass to the original server)
dscacheutil -q host -a name <a corp intranet name>       # GlobalProtect split DNS still answers
curl -sI https://<corp intranet site> | head -1          # app split tunnel still works
itsalwaysdns log -w -n 10                                 # action "bypass", "asked" = GlobalProtect's resolver
itsalwaysdns log -n 200 | grep -c "Loop guard"           # must be 0
```

## 6. Survival
After each step, repeat the `db.lab.example` lookup and check ne.log and ours.log:
1. Disconnect and reconnect GlobalProtect. **This is the step most likely to deregister ours**: GlobalProtect re-applies its configuration on connect.
2. Switch Wi-Fi networks, then sleep and wake.
3. Stop the daemon: `sudo launchctl bootout system/com.itsalwaysdns.daemon`.
   - Lookups must keep working (fail open). Public names resolve, lab names behave as in the baseline.
   - ours.log shows `daemon unreachable`.
   - Bring it back with `sudo launchctl bootstrap system /Library/LaunchDaemons/com.itsalwaysdns.daemon.plist`.
4. Daemon in `mode = "none"`, so pf and supplemental are off and the extension is the only interception. `itsalwaysdns status` self-test should still pass: the canary goes OS resolver → extension → daemon.
5. Back to `mode = "auto"`, so pf and the extension both run. Lookups work and there are no `Loop guard` entries (pf exempts the extension's direct sockets).

## 7. Clean up (if not keeping it)
```bash
$APP remove; $APP deactivate
```

## Results
Fill this in and send it with `doctor-baseline.txt`, `ne.log`, `ours.log`, `mdns.log` and `itsalwaysdns log -w -n 200`.

| Item | Result |
|---|---|
| Mac model, macOS version | |
| GlobalProtect version; GP DNS proxy payload present? (`profiles show -type configuration \| grep -i dnsProxy`) | |
| `build.sh` compiled cleanly (warnings?) | |
| Activation: approval prompt seen / MDM approved / errors | |
| Settings loaded from `providerConfiguration` or defaults | |
| After `enable`: both proxies running / ours deregistered (stop reason) / GP's deregistered | |
| `dscacheutil` lab lookup answered by ItsAlwaysDNS (step 4) | |
| Who asked (`client` pid → process) | |
| Public names, GP split DNS, intranet sites still OK (step 5) | |
| After GP reconnect: still running? | |
| After sleep/wake, Wi-Fi change | |
| Daemon stopped: lookups fail open? | |
| `mode = "none"` self-test passes? | |
| `mode = "auto"`: any `Loop guard` entries? | |
| Verdict: pursue this extension / use Prisma "Resolve Internal Domains" | |
