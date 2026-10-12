# YogaDNS: Runtime Behavior Observations (Clean-Room Input for ItsAlwaysDNS)

- **Prepared by:** behavior-test session, 2026-10-12
- **Subject:** YogaDNS for Windows 1.51 (Pro Free Trial), running as a normal desktop app (not the service), driver version 118
- **Purpose:** This document answers the open questions in `yogadns-functional-spec.md` (§4.2 and §6) through black-box runtime tests. It adds to the functional spec and does not replace it.
- **Audience:** the ItsAlwaysDNS implementation team.

---

## 0. Provenance and method

### 0.1 Clean-room boundary

All findings come from runtime inputs and outputs:
- DNS queries sent and the answers received
- timing
- what fake upstream servers received
- YogaDNS's own screen log at Debug level
- the `Configuration.xml` that YogaDNS writes
- the text, controls and screenshots of YogaDNS's own dialogs

No `.exe`, `.dll`, `.sys` or driver file was disassembled, decompiled, string-dumped or opened. No REA static-analysis or decompiler tool was used on any YogaDNS file. REA connected, but its native-UI tools target macOS (Mach-O) apps, so the Windows UI was driven with standard Win32 messages and UI Automation instead. The registry was not inspected.

### 0.2 Test rig

| Part | What it was |
|---|---|
| Fake upstream servers | Six local servers, S1 to S6, on `127.0.0.1:5301` to `:5306` (UDP and TCP). Server *N* answers `A 10.99.N.1`, `AAAA fd99::N` and `TXT "SN"`, each with TTL 5. Each server could be switched at runtime to `drop` (stay silent), `delay:<ms>`, `servfail` or `nxdomain`. Every query a server received was logged. |
| Fake "original" server | `ORIG` on `127.0.0.1:53`. It answers `A 10.99.99.1`. |
| Client | Hand-built DNS packets (UDP or TCP) sent from `node.exe`, plus `Resolve-DnsName` and `nslookup`. Most queries went to `192.168.1.1:53`, the Wi-Fi router and the system's default DNS. A name that no rule caught was **bypassed** to the router, which answered from the real internet. A name that a rule **processed** came back with a `10.99.N.1` answer that identifies the server used. |
| Ground truth | The YogaDNS screen log, set to **Debug** and read by text extraction, names the rule (`rule=<name>`) for every query. Every result below was checked against it. |
| Configuration | Servers, rules, pools and Advanced settings were all created in YogaDNS's own dialogs. Pool membership needed a mouse drag-and-drop. The resulting XML was then read back. |
| Restore | The original `Configuration.xml` was backed up first. At the end it was restored through **File → Import Configuration**. The restored file is byte-identical to the original (SHA-256 `BEC2A3C3…9B06`). The screen log level was set back to Normal, and the fake servers were stopped. |

### 0.3 Test-only quirk

Queries addressed to `127.0.0.1:53` **are** captured, and bypass works for them. A **processed** reply to such a client was never delivered, however: the client timed out even though the log showed `reply … ips=10.99.1.1`. For that reason every processed-path test used a non-loopback original server (`192.168.1.1`). This looks like a YogaDNS limitation with loopback reply injection. It is not behavior to copy.

### 0.4 Confidence scale

- **High:** directly observed, repeatable, and consistent with the log.
- **Medium:** observed, but the exact rule behind it is inferred from a limited number of cases.
- **Low:** suggestive only.

---

## 1. Q1: Does a bare mask (`example.com`, no `*.`) match subdomains?

**Answer: No. A bare mask matches only the exact name, case-insensitively.**

**Steps**
1. Create rule `Bare`: hostnames `bare.yt` → Process → S1.
2. Query `bare.yt`, `BARE.YT`, `BaRe.yT`, `sub.bare.yt`, `a.b.bare.yt`, `Sub.Bare.Yt`, `xbare.yt` and `bare.yt.other`.

**Results**

| Query | Rule that matched (from log) | Answer |
|---|---|---|
| `bare.yt`, `BARE.YT`, `BaRe.yT` | `Bare` (A, AAAA and TXT all processed) | `10.99.1.1` / `fd99::1` from S1 |
| `sub.bare.yt`, `a.b.bare.yt`, `Sub.Bare.Yt` | `Default` (bypass) | NXDOMAIN from the router |
| `xbare.yt`, `bare.yt.other` | `Default` (bypass) | NXDOMAIN from the router |

Log excerpt:

```
bare.yt - process : server=S1 (Plain, 127.0.0.1:5301), rule=Bare
sub.bare.yt - bypass : rule=Default
```

**Confidence: High.**

---

## 2. Q2: Are mid-label wildcards (`ads*.example.*`) supported?

**Answer: Yes.** A mask is a **case-insensitive glob over the whole name**:
- `*` matches any run of characters, **including dots**, and can match nothing.
- `?` matches exactly one character.
- The mask must match the entire name; it is anchored at both ends.
- Multiple wildcards are allowed in one mask.

One special case applies to masks that start with `*`: such a mask also matches the apex. See §2.2.

### 2.1 Query matrix

Every rule below is Process → a fake server. The "Matched" column is taken from the log's `rule=` field.

| Mask | Matched | Not matched (went to Default) |
|---|---|---|
| `ads*.mid.yt` | `ads1.mid.yt`, `ads.mid.yt`, `adsfoo.mid.yt`, **`ads1.x.mid.yt`** | `xads1.mid.yt`, `a.ads1.mid.yt`, `mid.yt` |
| `ads*.ex2.*` | `ads9.ex2.com`, `ads9.ex2.org`, **`ads9.ex2.a.b`**, `ads.ex2.com` | `ex2.com` |
| `q?.qm.yt` | `q1.qm.yt` | `q12.qm.yt`, `q.qm.yt` |
| `?.qo.yt` | `x.qo.yt` | `xy.qo.yt` |
| `*lead.yt` | `lead.yt`, `xlead.yt`, `a.lead.yt`, `a.xlead.yt` | — |
| `*.star.yt` | **`star.yt`**, `a.star.yt`, `a.b.star.yt`, `STAR.YT` | `xstar.yt` |
| `**.ds.yt` | **`ds.yt`**, `x.ds.yt`, `a.b.ds.yt` | — |
| `*.*.mw.yt` | **`a.mw.yt`**, `a.b.mw.yt`, `a.b.c.mw.yt` | `mw.yt` |
| `a*b*c.ms.yt` | `abc.ms.yt`, `aXbYc.ms.yt`, `abbc.ms.yt` | `ac.ms.yt` |
| `in.*.yt` | `in.x.yt`, `in.x.y.yt` | `in.yt` |
| `*zqcont*` | `abczqcontdef.yt`, `a.zqcont.b` | — |
| `.dot.yt` (leading dot) | nothing | `dot.yt`, `a.dot.yt`, `a.b.dot.yt` |
| `trail.yt.` (trailing dot) | nothing | `trail.yt`, `a.trail.yt` |
| `UPPER.YT` | `upper.yt`, `UpPeR.yT` | — |
| `_srv.under.yt` | `_srv.under.yt` | — |
| `xn--bcher-kva.yt` | `xn--bcher-kva.yt` | — |
| `??SimpleHostnames??` | `zqcont`, `zqsimplehost`, `fileserver-zq` (single-label names) | — |

### 2.2 Apex rule for masks that start with `*` (Medium confidence on the exact formulation)

A plain glob would not let `*.star.yt` match `star.yt`, but YogaDNS does match it. The same happens with `**.ds.yt` → `ds.yt`, and with `*.*.mw.yt` → `a.mw.yt`. However, `*.*.mw.yt` does **not** match `mw.yt`. Two equivalent descriptions fit every observation:
- If a mask starts with `*`, YogaDNS also tests the query name with a dot prepended (`"." + qname`).
- Equivalently, a leading `*.` may match the empty string, and it may do so only once.

A mask that starts with a literal `.` gets no such treatment. In the observations, `.dot.yt` and `trail.yt.` never matched anything.

### 2.3 Hostname-list syntax (enforced when the Rule dialog's OK is pressed)

| Input | Result |
|---|---|
| `;` or line breaks between entries | Accepted. Spaces around an entry and empty entries (`;;`) are tolerated. |
| A space or tab *between* names (`a.yt b.yt`) | Rejected: "Hostname list error: Unexpected blank space found. Please make sure that you use semicolon (;) to separate hostnames." |
| `,` `/` `[` `]` `#` `:` `@`, or non-ASCII (`bücher.yt`) | Rejected: "Hostname list error: Incorrect symbol(s) found." Use punycode for IDNs. |
| A leading hyphen (`-dash.yt`) | Rejected: "Hostname list error: Unexpected hyphen found." |
| `_`, `?`, `*`, `**`, `a..b.yt`, a leading or trailing `.`, uppercase | Accepted. Leading and trailing dots never matched anything. |

- The list is stored **verbatim** in the `hostnames` attribute, including the original spacing and CRLFs.
- The rule list window shows a normalized form: lowercased, joined with `"; "`.

**Confidence: High** for the glob semantics. **Medium** for the exact apex formulation.

---

## 3. Q3: Block action — silent drop vs 0.0.0.0, and AAAA handling

**Answer:** The choice is made **per rule**. The Rule dialog shows a **"Resolve as 0.0.0.0"** checkbox, and it appears only when Action = Block. The checkbox is **checked by default** for a new Block rule. It is stored as `block_return_zero_ip="0|1"`, an attribute present only on block rules.

| Setting | Hint shown under Action | Client receives | Log |
|---|---|---|---|
| Checked | "Hostnames will be resolved as 0.0.0.0" | An immediate reply (about 4 ms) with NOERROR, QR=1, RD echoed, RA=0, AA=0 and one answer record with TTL 5:<br>• `A` query: `A 0.0.0.0`<br>• `AAAA` query: **`AAAA ::`**<br>• Any other type (TXT, MX, HTTPS, PTR were tested): **an `AAAA ::` record**, even though it does not match the question type | `zero.yt - block (return null IP) : rule=BlockZero` |
| Unchecked | "DNS request will be blocked." | **No reply at all.** The client times out (8 s observed). | `drop.yt - block : rule=BlockDrop` |

- In both cases the DNS Server field shows "No DNS server will be used." and no upstream is contacted.
- The TTL override (§7.6) does **not** apply to block answers; they stay at TTL 5.

Raw reply to `zero.yt TXT`. The question is type 16 (TXT); the answer is type 28 (AAAA), TTL 5, rdata `::`:

```
1234 8100 0001 0001 0000 0000 047a65726f 027974 00 0010 0001 | c00c 001c 0001 00000005 0010 00000000000000000000000000000000
```

**Confidence: High.**

---

## 4. Q4: Rule bound to a down adapter when "ignore rule when interface down" is unchecked

**Answer: It fails closed.** The query is answered immediately with a null IP, the same reply format as Block with "Resolve as 0.0.0.0". There is **no** fall-through to later rules and no upstream contact.

| `ignore_rule_if_interface_down` | Effect for a matching rule bound to a down adapter | Log |
|---|---|---|
| `1` (checked) | The rule is skipped, and evaluation continues with the next matching rule, or Default. | `ifdown.yt - find next rule : server=S1 (Plain, 127.0.0.1:5301), interface=Ethernet (down), rule=IfDown (skipped because of interface)`<br>then `ifdown.yt - process : server=S2 (…), rule=IfDownNext` |
| `0` (unchecked) | Blocked with a null IP:<br>• A → `0.0.0.0`<br>• AAAA → `::`<br>• other types → `AAAA ::`<br>TTL 5, about 10 ms. The next rule, which also matched, was never used. | `ifdown.yt - blocked because of interface : server=S1 (…), interface=Ethernet (down), rule=IfDown` |

**Steps**
1. Ethernet is physically disconnected. The Action dropdown shows it as "Process via Ethernet [down]".
2. Create rules:
   - `IfDown`: `ifdown.yt` → Process via Ethernet → S1
   - `IfDownNext`: `ifdown.yt` → Process → S2
   - `IfDownDef`: `ifdowndef.yt` → Process via Ethernet → Default
3. Query both names with the global checkbox **checked**, then again with it **unchecked**.

**Further observations**
- The behavior is the same whether the DNS Server is a named server or **Default**. For Default, the log shows the down adapter's own configured DNS server.
- The behavior is the same when the adapter is identified by **name**, **Wi-Fi SSID** or **DNS suffix** (§7.3). An identifier that matches no current adapter is treated as `[down]`, so with the flag off it fails closed and with the flag on it is skipped.
- In the original profile on this machine the flag was `1`.

**Confidence: High.**

---

## 5. Q5: Pool selection and failover

**Answer:** Both behaviors exist. Each pool has a **type**, set by **Server Pools → select pool → "Type..."**. This explains the conflict between the docs and the changelog.

| Type (UI wording) | XML | Selection | Background testing | In-query failover |
|---|---|---|---|---|
| **Redundancy**: "Automatically monitor DNS servers and use the best one." (default for a new pool) | `type="redundancy" redundancy_test_host="<host>" redundancy_recheck_delay="<s>"` | **Sticky**: every query goes to the single current best member, the one with the lowest measured RTT. The member changes only at check rounds. | Yes | **No** |
| **Load Balancing**: "On each request use a random DNS server from the pool." | `type="balancing"` | Uniformly **random per query**, not round-robin. 60 queries split 20/16/24, with runs such as `6666`. | None | **No** |

Redundancy options are set under Pool Type → **Options...** → "Redundancy Pool Options":
- **Test hostname:** default `iana.org`
- **Recheck in:** seconds, default `60`

The pool window caption still reads "A random server from the pool will be used for each request." whichever type is chosen.

### 5.1 Redundancy pool (PoolA = S1, S2, S3; test host `probe.poola.yt`; recheck 15 s)

**Probing**
- Probing starts as soon as the pool is saved, even before any rule uses it.
- Each round sends **two** A queries for the test host to **every** member. They are logged as `DNS Server Checker: Server S1 (Plain, 127.0.0.1:5301): OK, rtt=13 ms`.
- Rounds repeat about every 16 s for a 15 s setting, i.e. the interval plus the probe time.
- A silent member is logged as `…: Timeout` about 3 s after the round starts.

**Selection by RTT**
- Setup: S1 delayed 150 ms, S2 40 ms, S3 90 ms. Every query went to **S2**.
- Then S2 was raised to 250 ms. Queries kept going to S2 until the next check round (01:47:05). From then on every query went to **S3**, the next lowest. The switch happened at the round, not when the first slow query was seen.

**Failure of the active member**
- Setup: S1 was active, then switched to `drop`.
- The query already sent to S1 was **not** retried on another member. The fake-server logs show it reached S1 only.
- The client got no reply. YogaDNS logged `g1-r2.pa.yt - request timeout : server=S1` about 22 s later.
- The next query, 7 s later after a check round had completed, went to S3.

**Possible history effect (Low confidence)**
- Right after S2 recovered from a failure, the pool picked S3 (6–14 ms) over S2 (4–7 ms). Selection may weigh recent failures or average RTT over several rounds rather than only the last round.

### 5.2 Load-balancing pool (PoolB = S4, S5, S6)

- With S4 set to `drop`, S4 was still picked for 15 of 30 queries. Every one of those 15 timed out at the client (3 s timeout).
- The fake servers received each query exactly once: no retry, no avoidance of the dead member over 50 s, and no background probes. No `Checker` lines ever appeared for S4 to S6.

### 5.3 Single server, not in a pool (applies to every Process path)

- The upstream is tried **once**. YogaDNS waits about **21 s**, then logs `request timeout`.
- The client receives **nothing**: no SERVFAIL. A client with a 40 s timeout also received nothing, for both A and AAAA.
- Upstream `SERVFAIL` and `NXDOMAIN` replies are passed through to the client unchanged.
- If the connection itself fails (e.g. a binding error), the log shows `error: connect failed with error 10049` and then `Server fail: S3`, and the server's row turns red in the DNS Servers list.

**Confidence: High** for the pool types, stickiness vs randomness, probing, absence of failover, and switching at check rounds. **Medium** for "lowest RTT" as the exact metric.

---

## 6. Q6: What `blockTcpPort53` and `clearDnsCache` do

Both flags are in **Configuration → Advanced...** ("Advanced Settings"). The **Defaults** button sets both on. Both were on in the original profile.

### 6.1 `blockTcpPort53`: "Block plain DNS over TCP from System Resolver"

- **On:** every outbound **TCP connection to remote port 53** is refused at connect time:
  - The client gets `WSAEACCES` (Node reports `EACCES`) in about 12 ms.
  - This applied to **every process** tested, despite the label: `node.exe`, `svchost.exe` (the DNS Client, via `Resolve-DnsName -TcpOnly`, which failed after about 3.3 s) and `itsalwaysdns.exe`.
  - It applies to every name. Rules are never consulted: `bare.yt`, which has a Process rule, was blocked too.
  - TCP to other ports is unaffected (e.g. a direct TCP query to `127.0.0.1:5301`).
  - Log: `TCP DNS request - blocked : server=192.168.1.1:53, program=node.exe, pid=23080`. No query name is logged, because blocking happens before any payload.
- **Off:** TCP/53 passes through **untouched**, and rules are **not applied**:
  - `bare.yt` (Process rule) and `zero.yt` (Block rule) were answered over TCP by the original server with real data.
  - Log: `TCP DNS request - bypassed : server=…:53, program=…, pid=…`

YogaDNS never applies rules to DNS over TCP. This flag only chooses between *refuse the connection* and *let it leak*.

Inference, not tested: with the flag on, a client that receives a truncated (TC=1) UDP answer cannot retry over TCP, so large responses fail.

### 6.2 `clearDnsCache`: "Clear DNS cache on configuration change"

- **On:** each time **OK** is pressed in a configuration dialog, YogaDNS flushes the **entire** Windows DNS client cache and logs `DNS cache cleared.`
  - Observed for DNS Servers, Rules and Advanced Settings, including an OK with no edits.
  - The flush covers unrelated cached names: `example.com` and `iana.org`, cached via the system resolver, disappeared from `Get-DnsClientCache`.
- **Off:** the same OK presses left the cache intact and produced no log line.
- The new value takes effect for the very save that changes it:
  - Saving Advanced with the flag going 1 → 0 did **not** flush.
  - Saving it with the flag going 0 → 1 **did** flush.
- No flush was logged at app start in this session's startup log. A restart was not re-tested.

**Confidence: High.**

---

## 7. Other open questions resolved along the way

### 7.1 Profile XML schema (spec §6 Q1, Q2)

Observed shapes. The values are from the test profile.

```xml
<Rule name="Bare" enabled="1" dnssec_local_validation="0" dnssec_reject_unsigned="0"
      hostnames="bare.yt" action="process_server" action_id="1000"
      interface_id="" interface_id_type="id" interface_name="" />
<Rule name="BlockZero" … block_return_zero_ip="1" hostnames="zero.yt" action="block" action_id="0" … />
<Rule name="PoolARule" … hostnames="*.pa.yt" action="process_pool" action_id="1006" … />
<Rule name="IfDown" … action="process_server" action_id="1000"
      interface_id="{GUID}" interface_id_type="id" interface_name="Ethernet" />
<Rule name="Default" … hostnames="*" action="bypass" action_id="0" … />
<DnsPool id="1006" name="PoolA" type="redundancy" redundancy_test_host="probe.poola.yt"
         redundancy_recheck_delay="15"><DnsServer id="1000" /><DnsServer id="1001" /><DnsServer id="1002" /></DnsPool>
<DnsPool id="1007" name="PoolB" type="balancing"><DnsServer id="1003" />…</DnsPool>
<DnsServer id="1000" name="S1" port="5301" protocol="plain" af="2" ip="127.0.0.1" plain_use_tcp="0" />
```

**`action` values**

| Value | Meaning |
|---|---|
| `bypass` | Bypass |
| `block` | Block, with `block_return_zero_ip` |
| `process_server` | Process with a named server (`action_id` = server `id`), **or** with DNS Server = **Default** (`action_id="0"`) |
| `process_pool` | Process with a pool (`action_id` = pool `id`) |

- "Process via \<adapter\>" is not a separate action. It is `process_*` with non-empty `interface_*` fields.

**IDs and ordering**
- Server and pool `id`s share one sequence starting at 1000.
- In the file, `Rule` elements come first (in evaluation order, with Default last), then `DnsPool`, then `DnsServer`.
- `af="2"` was observed on IPv4 servers. That it means the address family is inferred, not tested.

### 7.2 Server dialog types (spec §6 Q11)

- The Type dropdown lists: **Plain, DNSCrypt, DNS over HTTPS, DNS over HTTPS/3, DNS over TLS, DNS over QUIC, NextDNS, DNSCrypt Relay**. DoH3 is therefore a **separate type**.
- Plain DNS over TCP is **not** a separate type. It is a checkbox under "Plain options": **"Use TCP instead of UDP"** (`plain_use_tcp`).
- The dialog's **Check** button sends two A queries for the profile's `testTarget` (`iana.org`) and shows a result such as "OK rtt=13 ms".

### 7.3 Adapter identification and network-presence triggers (spec §6 Q3, Q4)

- The Action dropdown lists:
  - "Process via \<adapter\>" for every adapter, with `[down]` appended when disconnected
  - entries created through the advanced dialog, e.g. "Process via Wi-Fi (by name)", "Process via localdomain (DNS suffix)", "Process via X (SSID) [down]"
  - a final item, **"Process via [more options]..."**
- "[more options]..." opens **"Advanced Network Interface"**: "Use network interface that has the following attribute:"
  - **Attribute** is one of **Adapter ID**, **Adapter Name**, **SSID of Wi-Fi Network** or **DNS Suffix of Connection**.
  - **Value** is an editable dropdown, prefilled with the values currently present (adapter GUIDs, adapter names, known SSIDs, connection suffixes).

| Attribute | `interface_id_type` | `interface_id` | `interface_name` |
|---|---|---|---|
| Adapter ID | `id` | the adapter GUID | the adapter name |
| Adapter Name | `name` | the name | empty |
| SSID of Wi-Fi Network | `ssid` | the SSID | empty |
| DNS Suffix of Connection | `dns_suffix` | the suffix | empty |

- The "trigger" and the "Process via" binding are **the same field**. The attribute picks the adapter that the upstream socket is bound to. If no adapter currently matches, the rule counts as `[down]`, and §4 then applies.
- Binding the upstream socket to the Wi-Fi adapter while the server address was `127.0.0.1` failed with `connect failed with error 10049`. The query was then lost (§5.3).

### 7.4 Answer source seen by the client (spec §6 Q15)

- Processed answers arrive **from the original destination IP:port** (e.g. `192.168.1.1:53`), carrying the **client's own transaction ID**.
- Upstream, YogaDNS uses a fresh ID. The log line is `dns id info: orig=485, int=3, out=41083`.
- The upstream message's flags (e.g. RA=1) come through unchanged. Only the TTL may be rewritten (§7.6).

### 7.5 DNS Server = Default

- **Process → Default** queried the system default interface's DNS (`server=192.168.1.1 (Plain, 192.168.1.1)`).
- **Process via Ethernet → Default** used the Ethernet adapter's own configured DNS address.

### 7.6 TTL override (`ttlMin`/`ttlMax`)

- The Advanced dialog has an "Override TTL to match the following range" group with Min and Max fields. The defaults are 0 and 2147483647.
- The override clamps TTLs in **processed** answers only:
  - upstream TTL 5 with min=30 → 30
  - upstream TTL 5 with max=3 → 3
- **Bypassed** answers are not touched (`example.com` kept TTL 2884 with max=60), and neither are **block** or null-IP answers (TTL 5).

### 7.7 Log grammar additions (beyond spec Appendix A)

```
<qname> - dns id info: orig=<client id>, int=<internal id>, out=<upstream id>
<qname> - reply : type=A, id=<upstream id>, intId=<internal id>, ips=<list>          (also on reply (direct), with intId=0)
<qname> - block (return null IP) : rule=<r>
<qname> - block : rule=<r>
<qname> - find next rule : server=<srv>, interface=<if> (down), rule=<r> (skipped because of interface)
<qname> - blocked because of interface : server=<srv>, interface=<if> (down), rule=<r>
<qname> - request timeout : server=<srv>, intId=<n>
<qname> - error: connect failed with error <winsock code>
Server fail: <server name>
DNS Server Checker: Server <name> (<proto>, <addr>): OK, rtt=<n> ms | Timeout
TCP DNS request - blocked : server=<ip>:53, program=<exe>, pid=<n>
TCP DNS request - bypassed : server=<ip>:53, program=<exe>, pid=<n>
DNS cache cleared.
```

- In the `process` line, pool members appear as `server=S6 (Plain, pool PoolB, 127.0.0.1:5306)`.
- An adapter-bound `process` line appends `interface=<name or attribute> (<local IPs>)`.

### 7.8 Default Advanced settings

**Defaults** sets:

| Setting | Default |
|---|---|
| Clear DNS cache on configuration change | on |
| Intercept DNS packets injected by third party filters | off |
| Block plain DNS over TCP from System Resolver | on |
| Enable captive portal detection | off |
| TTL Min / Max | 0 / 2147483647 |

---

## 8. Not tested

- DNSSEC failure response (spec §6 Q10): it needs a server flagged DNSSEC-capable.
- Captive-portal detection (Q13).
- Bootstrap resolution of DoH, DoT or DoQ hostnames (Q14).
- Global `Configuration.xml` precedence (Q16).
- Where app-level settings are stored (Q17): the registry was not inspected.
- The Basic-edition limit (Q18): this install is a Pro trial.
- Hosts-file (`file://`) parsing (Q19).
- Driver mechanism (Q20).
- IPv6 transport for captured queries (Q21).
- mDNS, LLMNR (Q22).
- Behavior at app start or after a restart.

## 9. Evidence

Raw evidence is kept outside the repo, in the shared session-notes folder `side-session-notes/local_a36c5321-…/`:
- `yogadns-runtime-evidence-log.txt`: YogaDNS screen-log lines for test traffic only. Unrelated user browsing lines were filtered out.
- `yogadns-test-profile-snapshot.xml`: the full test profile as YogaDNS wrote it, with all of the rules, servers and pools above.

## 10. Side observation for the ItsAlwaysDNS team

While these tests ran, YogaDNS's log showed `itsalwaysdns.exe` sending its own port-53 traffic, which YogaDNS captured:
- UDP queries to `1.1.1.1`, `9.9.9.9` and `192.0.2.1` were captured and bypassed.
- TCP/53 connects to `192.0.2.1` were **blocked** by `blockTcpPort53`.

Anyone testing ItsAlwaysDNS on this machine while YogaDNS is running is therefore testing through YogaDNS. Exit YogaDNS, or account for it, when interpreting results.
