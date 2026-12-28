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
| `src/guard.rs` | Loop guards: port-53 hijack probe, in-flight caps, capture suspension (fail-open) |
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
- `tests/api.rs` covers API token, admin token and Host checks plus the main endpoints over HTTP.
- `tests/engine.rs::hijacking_upstream_loop_is_bounded` reproduces the GlobalProtect loop: the fake lab server re-sends every query back to the daemon. The in-flight cap (`src/guard.rs`) must end it with SERVFAIL. The test fails if the cap is removed.
- `tests/dnsproxy.rs` covers the DNS-proxy listener: routing and bypass to the header's original server over UDP and TCP, the loop guard, and ignoring unframed traffic.
- The DNSCrypt client is tested against an in-process DNSCrypt responder, and was verified live against Quad9 (`sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0`).

### Continuous integration
`.github/workflows/ci.yml` runs on every pull request and on pushes to `main`:
- `cargo test` on Linux, macOS (Apple silicon) and Windows. The Windows job uses the GNU toolchain, like the Windows builds.
- A check of the headless build (Linux), `cargo fmt --check`, and an unsigned compile of the macOS DNS-proxy extension.

The jobs don't install the service or change system DNS, so interception, file permissions and the tray still need a check on a real machine before a release.

Pull requests from forks run untrusted code. Keep the `pull_request` trigger (not `pull_request_target`), the read-only token and no secrets, and pin actions to a full commit SHA.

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

## Dependency advisories
Dependabot (`.github/dependabot.yml`) proposes crate updates every week, with minor and patch versions together and major versions separately, and GitHub Actions updates once a month.

Check `Cargo.lock` against the [RustSec advisory database](https://rustsec.org/) with `cargo audit` (`cargo install cargo-audit`). Known findings with no upgrade available yet:

| Crate | Advisory | Why it stays |
|---|---|---|
| `glib` 0.18 | RUSTSEC-2024-0429 | Held back by the GTK3 bindings used by the Linux tray |
| `proc-macro-error` 1.0 | RUSTSEC-2024-0370 (unmaintained) | Build-time dependency of the same GTK3 bindings |
| `curve25519-dalek` 4.1 | RUSTSEC-2026-0620 | Required by `crypto_box` 0.9. Affects Edwards/Ristretto arithmetic in nightly AVX-512 builds only; `crypto_box` key agreement uses X25519 |

`rustls` 0.23.48 deprecated the `ring` provider's `default_provider()` because it has no post-quantum key exchange. `src/upstream/tls.rs` still uses it and silences the warning, so `rustls` can keep getting updates. The replacement is the `aws-lc-rs` provider, which would add a second C crypto library to build.
