# Building, installing and rolling back

## Build the release bundle

```bash
export JAVA_HOME=/path/to/jdk-11
bash scripts/fetch-cloudstack-jars.sh      # official CloudStack 4.23.0.0 packages, sha256-verified
bash cloudstack-patches/build.sh
export CLOUDSTACK_TARGET_CP="$PWD/cloudstack-patches/build/classes:$(cat .cloudstack/classpath)"
bash build-dist.sh
```

Output: `dist/cloudstack-dns-technitium-0.2.0.tar.gz`. The build recompiles everything and refuses to produce a
bundle if the compiled patch classes do not match the hashes pinned in `patch-manifest.txt`.

## What is in the bundle

| Path | Purpose |
|---|---|
| `install.sh` | Single entry point: `--check`, `--apply`, `--rollback` |
| `package/` | The 16 patched CloudStack classes, their manifest, and the patch installer |
| `plugin/` | `cloud-plugin-dns-technitium-0.2.0.jar` and its installer |
| `tools/` | CloudStack API helper, async-job check, manifest drift check |
| `docs/` | This documentation |
| `VERSION`, `MANIFEST.tsv`, `SHA256SUMS` | Provenance and integrity |

The bundle contains no credential, token, key or endpoint.

## Install

On each CloudStack 4.23.0.0 management server, as root:

```bash
tar xzf cloudstack-dns-technitium-0.2.0.tar.gz && cd cloudstack-dns-technitium-0.2.0
JOB_CHECK_CMD=/path/to/job-check ./install.sh --check    # verify only; changes nothing
JOB_CHECK_CMD=/path/to/job-check ./install.sh --apply
```

The order is fixed: the CloudStack patches first (no restart), then the plugin (restart and health check). If the
plugin step fails, the installer restores the patched jar from the backup it just made.

### `JOB_CHECK_CMD`

The installer will not modify CloudStack while asynchronous jobs are running. `JOB_CHECK_CMD` must print a single
integer: the number of running jobs. `tools/check-active-jobs.py` does this through the CloudStack API using a
credential file with mode 0600. Because the installer runs as root, wrap it to run as the file's owner:

```sh
#!/bin/sh
exec sudo -n -u <credential-owner> env CLOUDSTACK_REQUIRE_CREDENTIAL_FILE=1 \
  CLOUDSTACK_CREDENTIALS_FILE=/path/to/protected/cloudstack-api.env \
  python3 /path/to/tools/check-active-jobs.py
```

### What the installers check

- **Patches:** the CloudStack version, the jar's file name and entry count, and the hash of every class against the
  manifest. Unknown bytes are refused. All 16 classes are injected in one archive update, the result is verified,
  and a checksum-verified backup is kept.
- **Plugin:** the jar's required entries, then an atomic swap, a management-server restart, and a health check.
  A failed health check restores the previous state automatically.

## Roll back

```bash
./install.sh --rollback /var/backups/cloudstack/<package-backup> /var/backups/cloudstack/<plugin-backup>
```

Each installer prints its backup path. A backup whose checksum does not verify is refused.

## Upgrading CloudStack

A CloudStack package upgrade replaces `cloudstack-4.23.0.0.jar` and therefore removes the patches. Run
`./install.sh --check` after every upgrade. Versions other than 4.23.0.0 are refused until the patches have been
rebuilt and re-pinned for them.

## More than one management server

Install on **one server at a time**. After each one, wait for the API to answer and confirm the `technitium` module
started without `ClassNotFoundException`, `NoClassDefFoundError`, `NoSuchMethodError` or `BeanCreationException`
in the management-server log before moving to the next. Do not run two different plugin versions side by side.
