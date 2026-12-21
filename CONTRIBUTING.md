# Contributing

Thanks for helping improve the Technitium DNS provider for Apache CloudStack.

## Ground rules

- **Every behaviour change ships with a test that failed before the change.** Put it next to the suite it belongs to
  (see the table in the README's *How it was tested* section).
- **Java 11, warnings are errors.** All Java compiles with `javac --release 11 -proc:none -Xlint:all -Werror`.
- **`cloudstack-patches/` modifies Apache CloudStack's own classes.** Changes there must keep the original Apache license
  header, stay as small as possible, and update `cloudstack-patches/install/patch-manifest.txt` and
  `docs/PACKAGE-PATCH-REGISTER.md` in the same pull request.
- **No credentials anywhere.** `dns_server_details` is non-secret configuration; tests use synthetic values; CI runs
  a secret scan on every push.

## Development setup

```bash
export JAVA_HOME=/path/to/jdk-11
bash technitium-plugin/test/run.sh                    # fast feedback, no CloudStack needed
bash scripts/fetch-cloudstack-jars.sh                 # once, for the full build
export CLOUDSTACK_TARGET_CP="$PWD/cloudstack-patches/build/classes:$(cat .cloudstack/classpath)"
bash cloudstack-patches/build.sh && bash technitium-plugin/build.sh plugin
```

## Pull requests

1. Open an issue first for anything larger than a bug fix, so the design can be agreed before you write it.
2. Keep pull requests focused: one change, its tests, and its docs.
3. Fill in the pull request template, including which suites you ran.
4. CI must be green: fast suites, full build against CloudStack 4.23.0.0, and the secret scan.

By contributing, you agree that your contributions are licensed under the Apache License 2.0.
