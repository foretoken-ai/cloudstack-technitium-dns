# API reference

The provider works through Apache CloudStack 4.23's standard DNS APIs, plus five zone-ownership APIs added by the
plugin. All examples use [CloudMonkey (`cmk`)](https://github.com/apache/cloudstack-cloudmonkey); any CloudStack API
client works.

## DNS servers

### `addDnsServer`

Registers a Technitium server. **Root admin only.**

```bash
cmk add dnsserver name=dns-primary provider=Technitium \
  url=https://dns-1.example.internal:53443 dnsapikey=<token> \
  nameservers=ns1.example.internal,ns2.example.internal
```

Before the row is saved, the provider makes a real Technitium API call (a zone listing) to prove the URL, the TLS
connection and the token. Public servers (`ispublic=true`) are refused. Technitium also appears as a provider in
CloudStack's own **Add DNS server** dialog, because the dialog lists whatever `listDnsProviders` returns.

### `updateDnsServer`

Changes a server, including the provider settings in its `details` map. **Root admin only.** If the URL or the token
changes, it is re-validated against Technitium before saving.

`details` is a nested map: submit each entry as `details[index].<key>=<value>`.

```bash
cmk update dnsserver id=<uuid> \
  details[0].technitium.provisioning.mode=catalog \
  details[1].technitium.catalog.zone=catalog.example.internal
```

Submitted entries are merged into the existing details. An omitted map changes nothing, an empty value clears that
key, and keys and values are limited to 255 characters. **Details are plain-text configuration and must never hold a
credential.**

### `listDnsServers` and `deleteDnsServer`

`listDnsServers` without a `provider` filter returns servers of every provider. The response never contains the API
token or the details. `deleteDnsServer` is root admin only; release or delete the server's zones first.

## Server settings (`details`)

| Key | Values | Default |
|---|---|---|
| `technitium.provisioning.mode` | `import-only`, `primary`, `catalog` | `import-only` |
| `technitium.catalog.zone` | lower-case catalog zone FQDN | required for `catalog` |
| `technitium.replication.verify` | `all-nameservers` (`catalog`), `none` (other modes) | by mode |
| `technitium.replication.timeout.seconds` | `1`–`120` | `45` (`catalog` only) |
| `technitium.secondary.ips` | `include` | primary NIC address only |
| `bgp_rib_url` | URL of a BGP RIB service | unset |
| `bgp_rib_allowed_hosts` | hosts the RIB URL may point to | unset |
| `bgp_rib_max_age` | maximum age of RIB data | unset |

Provisioning modes:

- **`import-only`** registers zones that already exist in Technitium (`createDnsZone existing=true`) and never
  creates one.
- **`primary`** creates a Primary zone on the registered server. It does not replicate, so it is not highly available.
- **`catalog`** creates the zone as a member of a Technitium catalog zone, then verifies it on every server listed in
  `nameservers` (2 to 64 FQDNs). See [CATALOG-ZONES.md](CATALOG-ZONES.md).

Invalid, unknown or out-of-range values are refused when the profile is used.

## Per-zone settings

Per-zone settings are server details named `zone.<dns-zone-uuid>.<key>`:

| Key | Meaning |
|---|---|
| `mode` | `restricted` is required before the zone can be associated with an Isolated network or VPC tier |
| `networks` | comma-separated network UUIDs allowed to use the zone |
| `allow` | comma-separated CIDRs; A/AAAA values outside them are refused |
| `rib` | `required` switches the routing proof from a gateway ping to the BGP RIB (see below) |
| `max_ttl` | maximum TTL for records in the zone (default TTL is 3600 seconds) |

## Zones

### `createDnsZone`

| Request | Behaviour |
|---|---|
| `existing=true` | Registers an existing Technitium zone as `IMPORTED`. The provider never modifies or deletes an imported zone. |
| `existing=false`, mode `import-only` | Refused before any request to Technitium. |
| `existing=false`, mode `primary` | Refuses if the zone already exists; otherwise creates it with restrictive zone-transfer and notify settings, the configured NS records, and a signed ownership marker that is read back. |
| `existing=false`, mode `catalog` | As `primary`, but only after confirming the catalog zone exists; the zone is created as a catalog member and must appear on every configured name server before the timeout. |

If a later step fails after Technitium confirmed the zone was created, the provider deletes that zone and nothing
else. An existing zone is never adopted.

#### Provisioning error codes

| Code | Stage that failed |
|---|---|
| `DNS_PROVISION_PROFILE_REFUSED` | The server's mode does not allow creation (for example `import-only`). |
| `DNS_PROVISION_CATALOG_UNAVAILABLE` | `catalog` mode: the catalog zone is missing or is not a catalog. |
| `DNS_PROVISION_CREATE_FAILED` | Technitium did not create the zone. Also used for unrecognised provider errors. |
| `DNS_PROVISION_MEMBERSHIP_FAILED` | `catalog` mode: catalog membership could not be confirmed. |
| `DNS_PROVISION_OWNERSHIP_FAILED` | The ownership marker could not be written or read back. |
| `DNS_PROVISION_AUTHORITY_FAILED` | `catalog` mode: not every name server served the zone in time. |
| `DNS_PROVISION_TRANSPORT_FAILED` | The Technitium API could not be reached. |
| `DNS_PROVISION_ALLOCATION_FAILED` | CloudStack could not allocate the zone. |

Error messages never include the zone name, endpoint, response body, credential or marker.

### `associateDnsZoneToNetwork`

Shared networks work as in stock CloudStack. **Isolated networks and VPC tiers** are Technitium-only and require:

1. `zone.<uuid>.mode=restricted`, the network's UUID in `zone.<uuid>.networks`, and the network's CIDR in
   `zone.<uuid>.allow`;
2. a valid, unique `subdomain` (an RFC-compatible label);
3. for a dynamically routed network, at least one BGP peer (on the network, its VPC, or the account);
4. a routing proof, one of:
   - **default:** the management server pings the network's gateway (the first address in its CIDR), which proves the
     network is routed to the server that publishes its records (`ping` must be installed);
   - **`zone.<uuid>.rib=required`:** every published address must sit inside a BGP-learned prefix reported by
     `bgp_rib_url`.

Any other `rib` value is refused rather than ignored.

## Records

The provider handles `A`, `AAAA`, `CNAME`, `MX`, `NS`, `PTR`, `SRV` and `TXT` records, through the standard
`createDnsRecord`, `updateDnsRecord`, `deleteDnsRecord` and `listDnsRecords` APIs and automatically from VM events:

- VM start, rename, stop and destroy create, update or remove the VM's A/AAAA record.
- With `technitium.secondary.ips=include`, secondary NIC addresses are published as extra values and removed when
  released.
- Records must fall inside their zone; the `allow` and `max_ttl` settings apply.
- The ownership marker (`_cloudstack-owner.<zone>`) is reserved: it is hidden from record lists and cannot be edited.

## Zone ownership APIs

Every zone the provider creates carries an HMAC-signed ownership marker. The provider modifies, releases or deletes
only zones whose marker it can verify.

| API | Who | What it does |
|---|---|---|
| `getTechnitiumZoneOwnership` | any user with access to the zone | Returns the ownership status; never a key or a marker value. |
| `reconcileTechnitiumZoneOwnership` | root admin | Reports every zone whose ownership is not healthy (up to 100 per call). Report only: it changes nothing. |
| `rotateTechnitiumZoneOwnership` | root admin, exact zone name | Replaces the zone's ownership key. The new marker is written and verified before the old one is removed. |
| `repairTechnitiumZoneOwnership` | root admin, exact zone name | Rewrites a damaged marker from the key CloudStack already holds. |
| `releaseTechnitiumZoneOwnership` | root admin, exact zone name | Removes the zone from CloudStack's management **without deleting it in Technitium**, and removes the marker. |

The exact-name confirmation is the `confirmzonename` parameter.

## Not supported, by design

Public Technitium servers, adopting existing zones, force-deleting a zone the provider cannot prove it owns, managing
catalog topology from CloudStack, and storing peer credentials. The legacy `catalog_zone` detail is not accepted; use
`technitium.catalog.zone`.
