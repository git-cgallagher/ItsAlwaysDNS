# Changelog

Notable changes to ItsAlwaysDNS. New entries go under "Unreleased".

## Unreleased

### Security
- Changing the config or browser policies over the local API now needs an admin token that only root/administrators can read. Before, any program on the machine could do it with the API token, which every local user can read.
- Configs saved over the API can only put `log.query_log_file` inside the ItsAlwaysDNS log folder. A path already set in the config file keeps working.
- Updated dependencies with published advisories. The one that matters most is `rustls-webpki`, which could accept certificates issued through distrusted emSign intermediates whose keys are public (CVE-2026-111943, Linux only). Also updated: `rustls`, `webpki-roots`, `webpki-root-certs`, `tokio`, `serde_json`, `url`, `rustix`, `tao` and `curve25519-dalek` 5.x.

### Added
- Contributing guide, code of conduct, security policy, and issue and pull request templates. Dependabot now proposes crate updates weekly and GitHub Actions updates monthly.
- `itsalwaysdns admin-token` prints the admin token for the dashboard. The token changes each time the service starts.
- Pull requests are now built and tested automatically on Linux, macOS and Windows.

- `doctor` reports `DNS_HIJACK` when another program, such as GlobalProtect's DNS proxy, answers every port-53 query on the Mac.
- `contrib/split-resolver`: a small script that sets up per-domain DNS through `/etc/resolver`, without running the service.

### Changed
- `rustls` is updated to 0.23.49 and no longer held back.
- ItsAlwaysDNS is now released under the MIT license instead of the internal-use license.
- The README credits Chris Gallagher, Appalachian Cloud Engineering (ACE), and the license names Chris Gallagher as copyright holder.
- The dashboard asks for the admin token the first time you validate or save a change.
- `itsalwaysdns config load` needs sudo (or an elevated terminal) while the service is running.

### Fixed
- DNS loop under GlobalProtect's DNS proxy, which could exhaust file descriptors and break all DNS on the Mac. The daemon now detects port-53 interception and turns pf off, limits outstanding upstream queries (8 identical, 512 in total), and also turns pf off after 3 failed self-tests in a row. This is covered by tests but hasn't been checked live with GlobalProtect.
- `panic` now stays in effect until `resume` or `install`. Before, a running service re-applied its redirections within 5 seconds.
- `doctor` on macOS 26: it reads the new packet-capture format, recognizes GlobalProtect's shortened process name, and captures for 10 seconds instead of 4, which had caused a false `GP_INPROCESS?`.
- On Windows, commands sent to the running service could occasionally fail with "connection was aborted".
