# Diagnostics (unsupported)

Two scripts used while bringing the provider up against a pair of Technitium servers. They are **not part of the
provider or its installer**, are not covered by CI, and may change or disappear. Read them before running them.

| Script | What it does | Changes anything? |
|---|---|---|
| `inspect-authority.py <zone>...` | Compares how a primary and a secondary Technitium server see the named zones (type, options, whether the expected records exist). Prints summaries, never credentials or record contents. | No (read-only) |
| `catalog-zones.py <command>` | Works with an RFC 9432 catalog zone on Technitium: `status` and `plan` are read-only; `apply`, `adopt`, `create-catalog` and `canary` **write to Technitium**. `apply` only touches zones named on the command line. | Some commands |

Both read Technitium credentials from the environment or from `~/.config/cloudstack-technitium/technitium.env`
(keep that file mode 0600): `TECHNITIUM_URL`, `TECHNITIUM_USER`, `TECHNITIUM_PASSWORD` or `TECHNITIUM_TOKEN` for the
primary, and `TECHNITIUM_PEER_URL` / `TECHNITIUM_PEER_PASSWORD` for the second server.

For production catalog setup, follow [docs/CATALOG-ZONES.md](../../docs/CATALOG-ZONES.md) instead.
