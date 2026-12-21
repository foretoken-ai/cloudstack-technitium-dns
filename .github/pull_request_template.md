## What this changes

<!-- One or two sentences: the problem and the change. Link the issue: Fixes #123 -->

## How it was tested

<!-- Which suites did you run? Paste the RESULT lines. A behaviour change needs a test that failed first. -->

- [ ] `technitium-plugin/test/run.sh`
- [ ] `technitium-plugin/test/run-provider-fake.sh`
- [ ] `technitium-plugin/test/run-provisioning-tests.sh`
- [ ] Full build against CloudStack 4.23.0.0 (`cloudstack-patches/build.sh`, `technitium-plugin/build.sh plugin`, `run-manager-release.sh`)
- [ ] `test-hardening.sh`

## Checklist

- [ ] Java compiles with `--release 11 -Werror`
- [ ] `cloudstack-patches/` changes keep the Apache license header and update `patch-manifest.txt` + `docs/PACKAGE-PATCH-REGISTER.md`
- [ ] No credentials, real hostnames or real IP addresses in code, tests or docs
- [ ] `CHANGELOG.md` updated under *Unreleased*
