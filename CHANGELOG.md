# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0-rc.1] - 2026-12-20

First public release candidate.

### Added
- Technitium `DnsProvider` plugin for Apache CloudStack 4.23.0.0 (`cloud-plugin-dns-technitium-0.2.0.jar`).
- Package patches for CloudStack 4.23.0.0: `Technitium` provider type, Isolated/VPC network association with
  gateway-reachability and optional BGP-RIB proof, `details` map on `updateDnsServer`, external zone references.
- Provisioning modes `import-only` (default), `primary` and `catalog`, with all-authority verification in catalog mode.
- HMAC-signed zone-ownership markers and root-admin ownership APIs (get, reconcile, rotate, repair, release).
- Opt-in publication of secondary NIC addresses (`technitium.secondary.ips=include`).
- Hash-gated, atomic installers with automatic and verified manual rollback, and a single release bundle.
- CI: fast suites, full build against the official CloudStack 4.23.0.0 packages, and a secret scan.
- Documentation of credential storage and rotation (Technitium token, zone ownership keys).
- Public documentation: API reference, catalog mode, packaging, patch register, project status.
- `contrib/diagnostics/`: unsupported bring-up scripts for Technitium catalog zones.

### Known limitations
- Not yet declared production-ready; see `docs/STATUS.md`.
- Package patches are reverted by CloudStack upgrades and must be re-applied.

[Unreleased]: https://github.com/foretoken-ai/cloudstack-technitium-dns/compare/v0.2.0-rc.1...HEAD
[0.2.0-rc.1]: https://github.com/foretoken-ai/cloudstack-technitium-dns/releases/tag/v0.2.0-rc.1
