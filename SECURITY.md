# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| `0.2.x` (pre-release) | Yes |
| older | No |

## Reporting a vulnerability

Please **do not** open a public issue for a security problem.

Report it privately through GitHub's private vulnerability reporting:
<https://github.com/foretoken-ai/cloudstack-technitium-dns/security/advisories/new>

Include the affected version, the CloudStack and Technitium versions, reproduction steps, and the impact you
observed. You will get an acknowledgement within 5 business days. We will agree a disclosure timeline with you
before anything is published.

## Scope notes

- The package patches run inside CloudStack's management server with its privileges. Issues that let a
  non-root-admin reach ownership or detail-writing paths are in scope and high priority.
- `dns_server_details` must never carry secrets. A path that stores or echoes a credential there is a vulnerability.
- Any path that returns, logs or puts in a URL the Technitium token (`dnsapikey`) or a zone ownership key is a
  vulnerability.

## Known weaknesses (documented, not vulnerabilities to report)

- Zone ownership keys are stored unencrypted in `dns_zone.external_reference`. Anyone who can read CloudStack's
  database or its backups can forge ownership markers for those zones. Mitigation: restrict database and backup
  access, and use `rotateTechnitiumZoneOwnership` after any suspected exposure. Encryption is on the roadmap.
- The Technitium token is encrypted at rest only when CloudStack database encryption is enabled
  (`db.cloud.encryption.type` other than `none`).

See the README's "Credentials and key management" section for the full storage and rotation model.
