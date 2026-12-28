# Changelog

Notable changes to ItsAlwaysDNS. New entries go under "Unreleased".

## Unreleased

### Security
- Updated dependencies with published advisories. The one that matters most is `rustls-webpki`, which could accept certificates issued through distrusted emSign intermediates whose keys are public (CVE-2026-111943, Linux only). Also updated: `rustls`, `webpki-roots`, `webpki-root-certs`, `tokio`, `serde_json`, `url`, `rustix`, `tao` and `curve25519-dalek` 5.x.
