# Technitium DNS provider for Apache CloudStack

A Technitium DNS Server provider plugin for Apache CloudStack 4.23 that publishes DNS records for virtual machines on isolated networks and VPC tiers, not just shared networks, with signed zone ownership, catalog-zone replication checks and a hash-verified installer.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://github.com/foretoken-ai/cloudstack-technitium-dns/actions/workflows/ci.yml/badge.svg)](https://github.com/foretoken-ai/cloudstack-technitium-dns/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/foretoken-ai/cloudstack-technitium-dns?include_prereleases&sort=semver)](https://github.com/foretoken-ai/cloudstack-technitium-dns/releases)
![Apache CloudStack 4.23.0.0](https://img.shields.io/badge/Apache%20CloudStack-4.23.0.0-orange)
![Java 11](https://img.shields.io/badge/Java-11%20bytecode-informational)

> **Status: pre-release (`v0.2.0-rc.1`).** Everything in this repository builds, and its test suites pass
> in CI against the official CloudStack 4.23.0.0 packages, and it has been exercised on a live CloudStack 4.23
> deployment, but it is **not yet declared production-ready**. See [`docs/STATUS.md`](docs/STATUS.md) for what
> has been verified and what remains open.

## The problem

Apache CloudStack 4.23 introduced a DNS framework that can create zones and publish a record for each
VM automatically. Out of the box, two things stop it working in most private clouds:

- **Only one provider exists.** `DnsProviderType` is an enum with a single constant, `PowerDNS`. If your
  authoritative DNS is **Technitium DNS Server**, there is no way to register it.
- **Automatic registration is limited to Shared networks.** Isolated networks and VPC tiers, which is
  where most tenant and infrastructure workloads live, are refused. A VM on a VPC tier gets no DNS name.

Operators end up hand-maintaining records, running scripts that drift from reality, or giving up on
names for anything that is not on a shared network.

## How it works

This project closes both gaps with two deliberately separate components:

| | `cloudstack-patches/`: changes to CloudStack itself | `technitium-plugin/`: the provider |
|---|---|---|
| What | 6 Apache CloudStack source files, patched (16 class entries in `cloudstack-4.23.0.0.jar`) | `cloud-plugin-dns-technitium-0.2.0.jar` |
| Source | [`cloudstack-patches/`](cloudstack-patches/) | [`technitium-plugin/`](technitium-plugin/) |
| Why | Adds `Technitium` to `DnsProviderType`, lets `DnsProviderManagerImpl` associate **Isolated/VPC** networks, adds a `details` map to `updateDnsServer`, and exposes a zone's external reference | Implements CloudStack's `DnsProvider` interface against the Technitium HTTP API, plus zone-ownership APIs |
| Survives a CloudStack upgrade | **No.** It must be re-applied (the installer detects drift) | Yes |

```mermaid
flowchart LR
    subgraph CS["CloudStack 4.23 management server"]
        BUS(("message bus:<br/>NIC lifecycle,<br/>secondary-IP events"))
        MGR["DnsProviderManagerImpl<br/>(patched: Isolated/VPC allowed)"]
        PLG["TechnitiumProvider<br/>+ ownership manager"]
        BUS --> MGR --> PLG
    end
    PLG -- "HTTP API: zones, records,<br/>options, catalogs" --> T1["Technitium DNS<br/>authority A"]
    PLG -. "read-back verification<br/>(catalog mode)" .-> T2["Technitium DNS<br/>authority B"]
    T1 -- "catalog zone<br/>replication" --> T2
```

What happens at runtime:

1. An operator registers a Technitium server with `addDnsServer` and creates or imports a zone with `createDnsZone`.
2. The zone is associated with a network, including **Isolated networks and VPC tiers**. Before associating, the
   manager proves the tier's gateway is reachable from the management server. For dynamically routed networks it
   also requires a BGP peer, and it can optionally require every published address to sit inside a BGP-learned
   prefix (`zone.<uuid>.rib=required`).
3. VM NIC lifecycle events (start, stop, rename, destroy) create, update and remove A/AAAA records. Secondary NIC
   addresses can be published as extra values (`technitium.secondary.ips=include`).
4. Every zone the provider owns carries an **HMAC-signed ownership marker** (a TXT record at
   `_cloudstack-owner.<zone>`). The provider will not modify, release or delete a zone whose marker it cannot verify.
5. In `catalog` mode, new zones are created as members of a Technitium catalog zone. The provider then verifies the
   zone on **every** configured authority before reporting success.

Full API behaviour: [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md).

## Compatibility

| Component | Supported | Notes |
|---|---|---|
| Apache CloudStack | **4.23.0.0 exactly** | The package installer's hash gate refuses any jar whose class bytes do not match the 4.23.0.0 baseline. |
| Java | **11** (`javac --release 11`, `-Werror`) | Matches the CloudStack 4.23 management server runtime. |
| Management server OS | Linux with the official Debian/Ubuntu packages | Paths: `/usr/share/cloudstack-management/lib`, `/usr/share/cloudstack-common/lib`. |
| Technitium DNS Server | HTTP API with `zones`, `records`, `options` and `catalogs` endpoints | Catalog-zone support is required **only** for `catalog` mode. The exact Technitium version used during testing was not recorded; please open an issue with yours. |
| Network types | Shared, **Isolated**, **VPC tiers** | Isolated/VPC association requires an explicit allow-list and a routing proof. |
| Not supported | PowerDNS (use CloudStack's built-in provider), CloudStack versions other than 4.23.0.0, public Technitium endpoints | |

## Quick start

Build and test everything on a workstation, with no CloudStack server needed:

```bash
git clone https://github.com/foretoken-ai/cloudstack-technitium-dns.git
cd cloudstack-technitium-dns
export JAVA_HOME=/path/to/jdk-11

# 1. Fast suites: pure Java + a fake CloudStack (Java 11 only)
bash technitium-plugin/test/run.sh                 # ownership primitives
bash technitium-plugin/test/run-provider-fake.sh   # provider against a fake CloudStack
bash technitium-plugin/test/run-provisioning-tests.sh
(cd tools && python3 -m pytest -q)

# 2. Full build against the official CloudStack 4.23.0.0 packages (~1.9 GB download, cached)
bash scripts/fetch-cloudstack-jars.sh              # downloads + sha256-verifies the .debs, writes .cloudstack/classpath
export CLOUDSTACK_TARGET_CP="$PWD/cloudstack-patches/build/classes:$(cat .cloudstack/classpath)"
bash cloudstack-patches/build.sh                   # package patches + their tests
bash technitium-plugin/build.sh plugin             # the plugin jar
bash technitium-plugin/test/run-manager-release.sh # manager tests on the real classpath
bash build-dist.sh                                 # release bundle: dist/cloudstack-dns-technitium-0.2.0.tar.gz
```

## Installation

The release bundle has one entry point. It installs both components in the only safe order: package
patches first (no restart), then the plugin (restart and health gate).

```bash
# as root on each CloudStack 4.23.0.0 management server
tar xzf cloudstack-dns-technitium-0.2.0.tar.gz && cd cloudstack-dns-technitium-0.2.0
JOB_CHECK_CMD=/path/to/job-check ./install.sh --check    # verify hashes, versions and preconditions
JOB_CHECK_CMD=/path/to/job-check ./install.sh --apply    # apply both components
./install.sh --rollback <package-backup-dir> <plugin-backup-dir>
```

- `JOB_CHECK_CMD` must be a protected command that prints the number of running CloudStack async jobs. The installer
  refuses to patch while jobs are in flight. The bundle never contains or reads a credential.
- The package installer is **hash-gated and atomic**. Unknown bytecode is a refusal. A failed step rolls back
  automatically, and a rollback is accepted only from a checksum-verified backup. See [`docs/PACKAGING.md`](docs/PACKAGING.md)
  and [`docs/PACKAGE-PATCH-REGISTER.md`](docs/PACKAGE-PATCH-REGISTER.md).
- **After every CloudStack upgrade**, re-run `--check`. The upgrade restores the vendor classes, so the patches must be re-applied.

No UI changes are needed. Once installed, **Technitium appears in CloudStack's own "Add DNS server" dialog**, because
the dialog lists whatever the `listDnsProviders` API returns. The provider settings below are not in the dialog; set
them with `updateDnsServer`.

## Configuration

Register the Technitium server (`addDnsServer`, in the UI or the API; root admin only), then tune it with
`updateDnsServer` details. Details are plaintext, non-secret operator settings, and **never** credentials:

| Detail | Values | Default |
|---|---|---|
| `technitium.provisioning.mode` | `import-only`, `primary`, `catalog` | `import-only` (never creates zones) |
| `technitium.catalog.zone` | canonical lower-case catalog FQDN | required for `catalog` only |
| `technitium.replication.verify` | `all-nameservers` (catalog) / `none` (other modes) | by mode |
| `technitium.replication.timeout.seconds` | `1`–`120` | `45` (catalog only) |
| `technitium.secondary.ips` | `include` | primary address only |

Details use CloudStack's nested-map form, `details[index].<key>=<value>`:

```bash
cmk update dnsserver id=<uuid> \
  details[0].technitium.provisioning.mode=catalog \
  details[1].technitium.catalog.zone=catalog.example.internal
```

Zone-ownership APIs: `getTechnitiumZoneOwnership` (status for any user with access to the zone), and root-admin-only
`reconcileTechnitiumZoneOwnership` (report-only), `rotateTechnitiumZoneOwnership`, `repairTechnitiumZoneOwnership`
and `releaseTechnitiumZoneOwnership` (the last three require typing the exact zone name). Per-zone settings for
Isolated networks and VPC tiers, and every API, are in [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md); catalog mode is
described in [`docs/CATALOG-ZONES.md`](docs/CATALOG-ZONES.md).

## Credentials and key management

The provider uses two secrets. Know where each one lives before going to production.

### 1. The Technitium API token (one per DNS server)

**What it needs.** Create a **dedicated Technitium user** for CloudStack, give it permission to view and modify
zones (and catalog zones if you use `catalog` mode), and create an API token **as that user**. Do not use an
administrator's token: anything the token can do in Technitium, CloudStack can do. Technitium's permission screens
differ between versions, so check yours.

**How it is supplied.** Pass the token as `dnsapikey` when you register the server:

```bash
cmk add dnsserver name=dns-primary provider=Technitium \
  url=https://dns-1.example.internal:53443 dnsapikey=<token> \
  nameservers=ns1.example.internal,ns2.example.internal
```

Avoid leaving the token in your shell history: read it from a protected file, or use your secrets tool.

**Where it resides and how.**

| Question | Answer |
|---|---|
| Where is it stored? | CloudStack's database, in the DNS-server row (`DnsServerVO.dnsApiKey`). |
| Is it encrypted at rest? | The field carries CloudStack's `@Encrypt` annotation, so it is encrypted with CloudStack's database encryption key **when database encryption is enabled**. Check `db.cloud.encryption.type` in `/etc/cloudstack/management/db.properties`; `none` means it is stored in plain text. |
| Is it ever returned by the API? | No. `DnsServerResponse` has no token field, so `listDnsServers` never shows it. |
| How is it sent to Technitium? | As an HTTP `Authorization: Bearer` header on each call. It is never put in a URL, and it is never echoed in errors or logs (a rejected token raises "the API token was rejected"). |
| Is it checked? | Yes. On `addDnsServer` and whenever the token or URL changes, the provider makes a real Technitium API call (a zone listing) and refuses the change if it fails. |
| Where must it never go? | `dns_server_details`. That map is plaintext configuration and is documented as never being a credential channel. |

**Rotation.** Create a new token in Technitium, then run `cmk update dnsserver id=<uuid> dnsapikey=<new-token>`.
The update is validated against Technitium before it is saved. Revoke the old token in Technitium after that.

### 2. The zone ownership key (one per zone, generated automatically)

Each zone the provider creates gets a random 32-byte key. It signs the ownership marker (a TXT record at
`_cloudstack-owner.<zone>`), which proves that CloudStack created the zone before it will change or remove it.

| Question | Answer |
|---|---|
| Where is it stored? | CloudStack's database, in `dns_zone.external_reference`, as `technitium-owner:v2:<key id>:<key>`. |
| Is it encrypted at rest? | **No.** That column has no `@Encrypt` annotation in CloudStack 4.23.0.0, so the key is in **plain text** in the database and in every database backup. |
| Is it ever returned by the API? | No. `DnsZoneResponse` has no reference field, and the ownership APIs return status only. |
| What if the row is lost? | The provider can no longer prove ownership, so it **refuses** to modify, release or delete that zone. That is safe, but the zone then needs manual handling in Technitium. There is no other copy of the key. |
| Rotation | `rotateTechnitiumZoneOwnership` (root admin, exact zone name required). It writes the new marker, verifies it, then removes the old one. |

**What to do in practice:** treat CloudStack database dumps and backups as secret material, restrict who can read
the `dns_zone` table, and rotate ownership keys if a backup may have been exposed. Encrypting this column is on the
roadmap (see below).

## How it was tested

Every suite below runs in [CI](.github/workflows/ci.yml) on each push, from a clean checkout:

| Suite | Command | What it proves |
|---|---|---|
| Ownership primitives | `technitium-plugin/test/run.sh` | Marker signing and verification, including HMAC known-answer vectors cross-checked with OpenSSL; compiles with **no** CloudStack classpath |
| Provider vs fake CloudStack | `technitium-plugin/test/run-provider-fake.sh` | Zone and record lifecycle, containment, reserved-marker protection |
| Provisioning modes | `technitium-plugin/test/run-provisioning-tests.sh` | `import-only` / `primary` / `catalog` profile parsing and refusals |
| Manager release | `technitium-plugin/test/run-manager-release.sh` | Ownership-release journal and ordering, against the real 4.23.0.0 classes |
| Package patches | `cloudstack-patches/build.sh` | Patches compile with `-Werror`; gateway-probe and provisioning-stage tests |
| Patch integrity | `tools/reconcile-package-manifest.py` | All 16 compiled patch classes match the hashes pinned in `patch-manifest.txt` |
| Installers | `cloudstack-patches/install/test-installer.sh`, `technitium-plugin/test/test-install-plugin.sh` | Hash gates, atomic apply, automatic and manual rollback, refusal paths |
| Hardening | `test-hardening.sh` | Access-control and ownership-release invariants: ACLs, root-only APIs, no row-deleting sweep, native cleanup only |
| Operator tools | `cd tools && python3 -m pytest` | Patch-manifest reconciler (compiled classes vs pinned hashes) |

Beyond CI, the provider has been exercised on a live CloudStack 4.23.0.0 deployment with two Technitium authorities:
VM create/rename/stop/start/destroy, TXT/MX/SRV records, allow-list refusals, Isolated and VPC association,
damaged-marker containment, secondary NIC addresses, and catalog mode on both authorities. What was verified and
what is still open is summarised in [`docs/STATUS.md`](docs/STATUS.md).

## Limitations and roadmap

- **Not production-declared.** The remaining work is listed in [`docs/STATUS.md`](docs/STATUS.md).
- **The package patches modify CloudStack's own jar.** They are not upstream, so every CloudStack upgrade reverts them.
  The long-term fix is upstreaming the enum and the Isolated-network gate to Apache CloudStack.
- **CloudStack 4.23.0.0 only.** Other versions need the patch manifest regenerated and reviewed.
- **`primary` mode is deliberately non-HA.** Use `catalog` mode with two or more authorities for replication.
- **Zone ownership keys are stored unencrypted** in CloudStack's database (`dns_zone.external_reference` has no
  `@Encrypt` in 4.23.0.0). The intended fix is to encrypt the reference with CloudStack's database key.
- No automatic adoption of existing zones, no force-delete and no raw-SQL repair, all by design.
- [`contrib/diagnostics/`](contrib/diagnostics/) holds two unsupported scripts used during bring-up. They are not
  part of the provider and not covered by CI.

Roadmap: encrypted ownership-key storage, challenge-based adoption of imported zones (proving control of a zone
before managing it), an upstream proposal for `DnsProviderType` extensibility and Isolated/VPC
registration, a version matrix beyond 4.23.0.0, and documented Technitium version coverage.

## Security

- The Technitium token is stored in CloudStack's database. It is encrypted at rest when CloudStack database
  encryption is enabled, never returned by the API, and sent only in an HTTP header. See
  [Credentials and key management](#credentials-and-key-management).
- **Zone ownership keys are stored unencrypted** in `dns_zone.external_reference`, so treat database backups as secret.
- `dns_server_details` is documented and enforced as non-secret configuration: it is never a credential channel.
- Public Technitium servers are refused by the provider.
- Ownership markers stop the plugin from changing zones it cannot prove it created. Releasing a zone is journaled
  and verified before CloudStack's native cleanup runs.
- Please report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the build, the test expectations
(every change ships with a test that failed first) and the Java 11 `-Werror` rule. This project follows the
[Contributor Covenant](CODE_OF_CONDUCT.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Files under `cloudstack-patches/src/` are modified
versions of Apache CloudStack sources and keep their original Apache license headers.

Built and maintained by [Foretoken AI](https://foretoken.ai).
