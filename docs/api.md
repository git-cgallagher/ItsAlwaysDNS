# ItsAlwaysDNS control API

The daemon serves a JSON API and the dashboard on a loopback address (default `http://127.0.0.1:5380`).

## Security
- Loopback only. Requests whose `Host` header is not `127.0.0.1[:port]`, `localhost[:port]` or `[::1][:port]` are rejected (DNS-rebinding protection).
- Every `/api/*` request needs the token: `Authorization: Bearer <token>` (or `X-ItsAlwaysDNS-Token: <token>`).
  - The dashboard page (`GET /`) embeds it as `<meta name="iad-token" content="…">`.
  - The tray app and CLI read it from the token file (`/Library/Application Support/ItsAlwaysDNS/state/api-token` on macOS, `%ProgramData%\ItsAlwaysDNS\state\api-token` on Windows, `/var/lib/itsalwaysdns/api-token` on Linux).
- These endpoints also need the admin token, in `X-ItsAlwaysDNS-Admin: <token>`: `PUT /api/config`, `PUT /api/config/json`, `POST /api/config/validate`, `POST /api/config/json/validate` and `POST /api/browsers/secure-dns`.
  - They make the service write files, or open files named in the config, as root/LocalSystem. The API token can't protect that, because every local user can read it.
  - The admin token is in `admin-token`, next to the API token file. Only root/administrators can read it, and it changes each time the service starts. `sudo itsalwaysdns admin-token` prints it.
  - Without it they return 403 with `"admin_required": true`.
- Any local user can still read status, config and the query log, and can pause, resume, flush or reload.
- Errors are `{"ok": false, "error": "message"}` with a 4xx/5xx status. A 401 means a wrong or missing token.

## Static
| Method | Path | Notes |
|---|---|---|
| GET | `/` | Dashboard HTML (`web/index.html` with `{{API_TOKEN}}` replaced) |
| GET | `/app.js`, `/style.css`, `/favicon.svg` | Dashboard assets (embedded in the binary from `web/`) |

## Endpoints

### `GET /api/status`
```json
{
  "version": "0.1.0", "platform": "macos", "uptime_secs": 120,
  "config_path": "/Library/Application Support/ItsAlwaysDNS/config.toml",
  "listen": ["127.0.0.1:53535", "[::1]:53535"], "api": "127.0.0.1:5380", "elevated": true,
  "interception": {
    "mode": "pf+supplemental",
    "layers": [{"name": "pf", "active": true, "detail": "pf anchor com.apple/itsalwaysdns: …"}],
    "selftest_ok": true, "selftest_ms": 1760000000000, "selftest_detail": "the OS resolver reaches ItsAlwaysDNS",
    "paused": false, "paused_until_ms": null
  },
  "stats": {"total": 10, "forwarded": 4, "bypassed": 5, "blocked": 0, "answered": 0, "cached": 1, "failed": 0, "selftest": 3},
  "cache": {"entries": 12, "hits": 3, "misses": 9},
  "servers": 2, "rules": 2,
  "routed_domains": ["lab.example", "selftest.itsalwaysdns.internal", "staging.example"],
  "warnings": ["…"],
  "last_log_id": 42
}
```
`selftest_ok` is `null` when not applicable (paused, mode `none`, not yet run).

### `GET /api/servers`
An array, one entry per configured server (including disabled ones):
```json
[{
  "name": "lab", "address": "10.0.10.53", "protocol": "udp", "description": "Lab network DNS",
  "interface": null, "enabled": true,
  "used_by": ["Lab"], "pools": [],
  "health": {
    "state": "ok",                  // ok | degraded | down | unknown
    "reachable": true, "resolves": true,
    "latency_ms": 12.3, "avg_ms": 11.0,
    "last_check_ms": 1760000000000, "last_ok_ms": 1760000000000,
    "detail": "resolved lab.example SOA",
    "probe": "lab.example SOA", "probe_answers": ["SOA ns1.lab.example"],
    "queries": 40, "failures": 0, "consecutive_failures": 0,
    "history": [{"ts_ms": 1760000000000, "state": "ok", "latency_ms": 12.3}]
  }
}]
```
`health` is `null` for disabled servers.

### `POST /api/servers/{name}/check`
Runs the health probe now and returns the server's `health` object. Returns 404 if no enabled server has that name.

### `POST /api/check`
Probes all servers and returns the same array as `GET /api/servers`.

### `GET /api/pools`
`[{"name": "staging-pool", "strategy": "failover", "members": [{"name": "a", "address": "10.0.0.1", "state": "ok"}]}]`

### `GET /api/rules`
Rules in evaluation order, plus the Default rule last:
```json
[{"index": 0, "name": "Lab", "enabled": true, "active": true,
  "domains": ["lab.example"], "domain_files": [], "action": "forward", "target": "lab",
  "interface": null, "when": {}, "types": [],
  "effective": "resolve with lab (10.0.10.53)"},
 {"index": null, "name": "Default", "enabled": true, "active": true, "domains": ["*"],
  "action": "system", "target": "system", "effective": "bypass: let the query continue to the server the OS chose"}]
```
`active` is false when a rule's network condition (`when`) or bound interface is down, or its target is disabled.

### `GET /api/log?after=&limit=&q=&action=&rule=&hide_selftest=true`
`{"last_id": 42, "entries": [LogEntry…]}`. Entries are oldest first: those with `id > after`, at most `limit` (default 500), newest kept. Poll with `after = last_id` for a live tail.
```json
{"id": 41, "ts_ms": 1760000000000, "client": "10.20.30.40:5000", "transport": "udp",
 "name": "db.lab.example", "qtype": "A", "original_server": "10.10.0.53:53",
 "rule": "Lab", "action": "forward", "upstream": "lab", "upstream_addr": "10.0.10.53",
 "interface": null, "rcode": "NOERROR", "answers": ["A 10.1.1.20"], "latency_ms": 12.4,
 "cached": false, "error": null}
```
`action` is one of `forward`, `bypass`, `block`, `answer`, `selftest`. Fields that are null may be omitted.

### `DELETE /api/log`
Clears the in-memory log.

### `GET /api/config`
`{"path": "...", "text": "<raw TOML>"}`

### `PUT /api/config`
The body is the raw TOML (`text/plain`). It is validated (a full engine build) before anything is written, saved with a `.bak` copy, and reloaded. Needs the admin token. A new `log.query_log_file` must be inside the log folder (`/Library/Logs/ItsAlwaysDNS`, `%ProgramData%\ItsAlwaysDNS\logs` or `/var/log/itsalwaysdns`); to log elsewhere, edit the config file. Responses: `{"ok": true, "warnings": [...]}`, or 422 with `{"ok": false, "error": "invalid configuration:\n  - …"}`.

### `POST /api/config/validate`
The body is raw TOML. Returns `{"ok": true, "warnings": []}` or `{"ok": false, "error": "…"}`. Nothing is saved. Needs the admin token, because validating opens the files a config names.

### `POST /api/reload`
Re-reads the config file. Returns `{"ok": true, "warnings": []}` or 422.

### `POST /api/cache/flush`
Flushes our cache and the OS resolver cache. Returns `{"ok": true, "os_cache_flushed": true}`.

### `POST /api/pause` `{"minutes": 15}` (or `{}` / no body = until resumed)
While paused, interception is removed and every query is bypassed to the system DNS.

### `POST /api/resume`

### `POST /api/query` `{"name": "db.lab.example", "type": "A"}`
Resolves through the rules exactly like a real client and returns `{"ok": true, "entry": LogEntry}`.

### `GET /api/network`
The network snapshot: `{"interfaces": [{"name", "label", "up", "addresses", "dns_servers", "dns_suffixes", "ssid", "is_default"}], "system_dns": [...], "search_domains": [...], "collected_ms": …}`

### `GET /api/doctor`
`[{"title": "…", "findings": [{"level": "ok|info|warn|fail", "title": "…", "detail": "…", "fix": "…"}], "raw": [["command", "output"], …]}]`. It can take several seconds (macOS runs a 4-second packet capture).

### `GET /api/browsers`
`{"policy": "unmanaged|disable", "browsers": [{"browser": "chrome", "installed": true, "secure_dns": "off (policy)", "managed_by_itsalwaysdns": true, "detail": "…", "needs_restart": false}]}`

### `POST /api/browsers/secure-dns` `{"disable": true, "browsers": ["chrome", "firefox"]}`
Writes (`disable: true`) or removes (`false`) Secure DNS policies. Returns `{"ok": true, "actions": ["…"]}`. On macOS one action tells the user to open a configuration profile and approve it.

## Additions (v0.1, round 2)
- **`GET /api/status`**: top-level `"state"` is one of `"ok" | "degraded" | "problem" | "paused"`, with `"state_reasons": [..]`.
  - `problem`: the self-test failed, or no interception layer is active (when the mode isn't `none`).
  - `degraded`: some layer is inactive, or a server is down or degraded.
- **`GET /api/rules`**: each rule has `"inactive_reason"`, either `null` or text such as `"interface 'utun4' is down"`, `"no network has DNS suffix 'corp.example'"`, `"disabled"`, or `"target server or pool is disabled or missing"`.
- **`GET /api/servers`**:
  - `protocol` is `null` for disabled servers.
  - `used_by` lists only enabled rules (plus `"Default"`).
  - The `effective` text for answer rules reads `A 127.0.0.1, AAAA ::1`.
- **Log entries** have `"truncated": true` when the UDP answer was cut down (TC). `rcode` no longer carries " (TC)".
- **`GET /api/log`** adds `"gap": true` when, in an unfiltered tail, more than `limit` entries arrived since `after` and some were skipped.
- **`POST /api/query`** results are matched to their own request, so concurrent test queries are safe.
- **`GET /api/config`** adds `"version"` (the file's modification time in ms).
  - `PUT /api/config?version=<v>` answers **409** if the file changed since that version.
  - Successful saves return the new `version`.
  - Saving keeps the file's existing line-ending style (CRLF stays CRLF).
- **`GET /api/config/json`** → `{"path", "config": <Config as JSON>}`.
  - It has the same shape as the TOML: `listen`, `interception`, `defaults`, `cache`, `log`, `api`, `health`, `browsers`, plus arrays `server`, `pool`, `rule`.
  - Optional fields may be absent.
- **`PUT /api/config/json`** takes the `Config` JSON, validates it, writes it as TOML and reloads. **Comments in the file are not preserved.** It returns `{"ok", "warnings"}`, or 422 with `{"error"}`.
- New `[[server]]` fields:
  - `pins` (hex SHA-256 certificate pins for tls/https/quic)
  - `force_tcp` (DNSCrypt or plain)
  - `relays` (DNSCrypt anonymization: `ip:port` or `sdns://` relay stamps)
  - `quic://host[:853]` addresses (DNS-over-QUIC)
- `[interception] skip_interfaces` (`pf_skip_interfaces` is still accepted as an alias).
- **`POST /api/import/yogadns`**: the body is a YogaDNS `Configuration.xml`. Returns `{"ok": true, "toml": "...", "notes": ["…"]}` with the converted config. Nothing is saved: put the TOML in the editor, then validate and save.
- **Pool strategy aliases:** `redundancy` means `fastest`, and `balancing` means `random`.
- **The default `defaults.block_mode` is now `zero`**, matching YogaDNS's default.
- **`GET /api/config/json`** also returns `version`. **`PUT /api/config/json?version=<v>`** answers 409 on mismatch and returns the new `version`. **`POST /api/config/json/validate`** validates a JSON config without saving.
- **`POST /api/import/yogadns`** merges into the current config: servers, pools, rules and the YogaDNS-covered settings are replaced, and `[listen]`, `[api]`, `[log]`, `[browsers]` and the interception mode are kept. `import-yogadns` on the CLI does the same with the active config file.
- **`gap`** is also reported when `hide_selftest=true`.
