# Catalog mode

In `catalog` mode the provider creates each new zone as a member of a
[catalog zone (RFC 9432)](https://www.rfc-editor.org/rfc/rfc9432). Technitium servers that subscribe to the catalog
then pick up the zone automatically, which gives you replicated DNS without CloudStack holding a credential for any
server except the one it is registered with.

## Before you enable it

Set up the catalog in Technitium first. CloudStack never creates, changes or deletes the catalog itself.

1. Create a zone of type **Catalog** on the server registered in CloudStack.
2. On every other authoritative server, add a **Secondary Catalog** zone that transfers from it.
3. Allow zone transfers and NOTIFY between the servers.
4. Confirm a test member zone appears on every server before pointing CloudStack at the catalog.

## Configure CloudStack

```bash
cmk update dnsserver id=<uuid> \
  details[0].technitium.provisioning.mode=catalog \
  details[1].technitium.catalog.zone=catalog.example.internal
```

| Key | Value |
|---|---|
| `technitium.provisioning.mode` | `catalog` |
| `technitium.catalog.zone` | the catalog zone's lower-case FQDN |
| `technitium.replication.verify` | `all-nameservers` (the only value accepted in this mode, and the default) |
| `technitium.replication.timeout.seconds` | `1`–`120`, default `45` |

The server's `nameservers` list must contain **2 to 64** distinct FQDNs (not IP addresses). They become the zone's
NS records, and the provider checks each one directly.

## What happens on `createDnsZone existing=false`

1. The provider confirms the configured catalog exists and really is a catalog zone.
2. It creates the zone with the catalog membership in the same request, then reads the membership back.
3. It writes the signed ownership marker and reads it back.
4. It queries every name server until each one serves the zone's SOA and the exact marker, or the timeout expires.

If any step after a confirmed creation fails, the provider deletes that zone and reports
`DNS_PROVISION_MEMBERSHIP_FAILED`, `DNS_PROVISION_OWNERSHIP_FAILED` or `DNS_PROVISION_AUTHORITY_FAILED`. It never
deletes or adopts a zone it did not just create.

## Choosing a mode

| Mode | Use it when |
|---|---|
| `catalog` | You run two or more Technitium authorities and want new zones replicated and verified. |
| `primary` | You run a single authority, or replicate by other means. No replication is checked. |
| `import-only` | Zones are created outside CloudStack; CloudStack only registers them. |
