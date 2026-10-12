# Development

## Layout
| Path | Contents |
|---|---|
| `src/dns.rs` | Minimal DNS wire format (parse queries, analyze and patch responses, synthesize answers) |
| `src/config.rs` | TOML model and validation; `config.example.toml` is the documented starter |
| `src/rules.rs` | Pattern compiler; hashed suffix/exact matching, regex/glob slow path, first match wins |
| `src/engine.rs` | Compiles config into rules and targets. `Runtime::handle` routes one query (self-test, DDR, block, answer, forward, bypass, cache, logging) |
| `src/upstream/` | Plain UDP/TCP, DoT, DoH (HTTP/2), DNSCrypt v2, DNS stamps, interface binding and reserved source ports (`net.rs`) |
| `src/pool.rs`, `src/health.rs` | Pool strategies; active probes and passive health |
| `src/cache.rs`, `src/querylog.rs` | Response cache; in-memory and JSON-lines query log |
| `src/server.rs` | UDP/TCP listeners, plain and DNS-proxy (header-framed) |
| `src/proxyproto.rs` | Header the macOS DNS-proxy extension puts in front of each flow (original server, pid) |
| `macos/DNSProxyExtension/` | Swift `NEDNSProxyProvider` system extension and host app (spike; built on a Mac with `build.sh`) |
| `src/daemon.rs` | Daemon lifecycle: interception watchdog, self-test, health loop, config hot-reload |
| `src/api.rs` | Loopback control API and embedded dashboard (`web/`) |
| `src/client.rs` | Blocking API client (CLI, tray) |
| `src/platform/` | OS backends (`macos/`, `windows/`, `linux/`). Pure parsers and generators (`macos_parse.rs`, `pfrules.rs`) are compiled on every OS so they're tested everywhere. |
| `src/browser.rs` | Browser Secure DNS policies |
| `src/main.rs` | CLI |
| `src/bin/tray.rs` | Menu bar / tray app |

## Building on Windows without MSVC
Use the GNU toolchain with a full MinGW-w64 (WinLibs) on PATH, because `ring` needs a C compiler:
```bash
rustup default stable-x86_64-pc-windows-gnu
export PATH="$HOME/.cargo/bin:<WinLibs>/mingw64/bin:$PATH"
cargo test
```

## Cross-checking other platforms
```bash
rustup target add aarch64-apple-darwin x86_64-unknown-linux-gnu
cargo check --bins --lib --no-default-features --target aarch64-apple-darwin
cargo check --bins --lib --no-default-features --features tray --target aarch64-apple-darwin
cargo check --lib --no-default-features --target x86_64-unknown-linux-gnu
```
The `tls` feature needs a C cross-compiler for the target (`ring`), so cross-checks leave it off. The TLS code is platform-independent and fully exercised on the host.

## Tests
- Unit tests sit next to the code.
- `tests/engine.rs` runs real listeners against fake upstream DNS servers on loopback. It covers routing, bypass, block, answers, the cache, pool failover, TCP fallback, rejecting unsigned answers, pause, the self-test and DDR.
- `tests/api.rs` covers token and Host checks plus the main endpoints over HTTP.
- `tests/dnsproxy.rs` covers the DNS-proxy listener: routing and bypass to the header's original server over UDP and TCP, the loop guard, and ignoring unframed traffic.
- The DNSCrypt client is tested against an in-process DNSCrypt responder, and was verified live against Quad9 (`sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0`).

## Running a dev daemon without admin rights
```toml
[listen]
addresses = ["127.0.0.1:15353"]
[interception]
mode = "none"
[api]
listen = "127.0.0.1:5399"
```
```bash
cargo run -- --config dev.toml run
cargo run -- --config dev.toml status
```
