# CloudStack patch register

The provider needs six small changes to Apache CloudStack 4.23.0.0's own code. They compile to 16 entries in
`cloudstack-4.23.0.0.jar`, each pinned by SHA-256 in
[`cloudstack-patches/install/patch-manifest.txt`](../cloudstack-patches/install/patch-manifest.txt).

| # | Source file | Change |
|---|---|---|
| 1 | `dns/DnsProviderType.java` | Adds `Technitium` to the provider enum, so CloudStack (and its UI) can offer it. |
| 2 | `dns/DnsProviderManagerImpl.java` | Allows Isolated networks and VPC tiers for Technitium (with the checks in the API reference), root-admin-only server changes, the `details` map, and secondary-IP events. |
| 3 | `api/command/user/dns/ListDnsServersCmd.java` | `listDnsServers` without a provider filter returns every provider's servers. |
| 4 | `dns/DnsZone.java` | Exposes the zone's external reference (where the ownership reference is kept). |
| 5 | `dns/vo/DnsZoneVO.java` | Supplies that stored value to the provider. |
| 6 | `api/command/user/dns/UpdateDnsServerCmd.java` | Adds the nested `details` map to `updateDnsServer`. |
| 7–16 | — | Inner classes compiled from `DnsProviderManagerImpl.java` (`$1`–`$7`, and the NIC, VM and VM-rename event subscribers). |

## Rules

- **The manager class and its ten inner classes are one unit.** Install all 16 entries together, never one class on
  its own.
- **Build against the exact target version.** The patch classes must be compiled against that CloudStack release's
  own libraries with Java 11, and their hashes reviewed and pinned before installing.
- **`details` is never a credential store.** CloudStack has no secret classification for this map, so tokens,
  passwords and keys must not be put in it.
- **These are local patches, not upstream.** A CloudStack upgrade reverts them; see [PACKAGING.md](PACKAGING.md).
