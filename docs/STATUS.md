# Project status

**Current release: `v0.2.0-rc.1` (pre-release).** The code builds and every automated suite passes in CI against the
official Apache CloudStack 4.23.0.0 packages. It is **not yet declared production-ready**.

## Verified on a live deployment

The provider has been run against a CloudStack 4.23.0.0 deployment with one management server and two
Technitium DNS authorities. These behaviours were exercised end to end:

- Registering a Technitium server and creating an owned zone, with the apex NS records and signed ownership marker
  read back from DNS.
- Associating the zone with **Isolated** networks and **VPC tiers**, and refusing a tier whose gateway was not
  reachable from the management server.
- A/AAAA records following the VM lifecycle: create, rename, stop/start and destroy, with each record removed
  when its VM was destroyed.
- TXT, MX and SRV records, and allow-list refusals.
- Secondary NIC addresses published and removed through CloudStack's secondary-IP events
  (`technitium.secondary.ips=include`).
- Containment of a damaged ownership marker: the provider refused to modify the zone.
- Releasing an imported (row-only) zone.
- `catalog` mode, with the zone verified on both authorities.
- Deleting an owned zone with ownership verified, leaving no server row, zone, VM or record behind.

## Open before a production-ready (1.0) release

- **Multiple management servers.** Rolling install across more than one management server, and re-applying the
  package patches after a CloudStack upgrade, have not been accepted on a live deployment.
- **Authorization and tenant isolation.** Root, domain-admin and tenant access to every API is covered by
  source-level tests and needs a full acceptance pass on a live deployment.
- **Owned-zone release.** `releaseTechnitiumZoneOwnership` for an owned zone, including recovery when marker
  cleanup fails part-way, is covered by tests but not yet exercised live.
- **Technitium version coverage.** The Technitium versions tested are not yet documented.
- **Ownership-key storage.** Ownership keys are stored unencrypted in CloudStack's database (see the README's
  *Credentials and key management* section).

Progress on these items is tracked in the [issue tracker](https://github.com/foretoken-ai/cloudstack-technitium-dns/issues).
