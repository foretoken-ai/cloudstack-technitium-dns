#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# Assemble the central, self-contained Technitium DNS provider bundle.
#
# Contents (no credentials, no live endpoints):
#   package/  vendor-jar patch classes + manifest + installer
#   plugin/   complete plugin JAR + installer
#   tools/    API helper, job preflight, manifest verifier
#   docs/     acceptance, API reference, readiness, release notes
#   install.sh, VERSION, MANIFEST.tsv, SHA256SUMS
#
# Usage:
#   JAVA_HOME=<jdk11> CLOUDSTACK_TARGET_CP=<jar1:jar2> ./build-dist.sh
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
VERSION=${VERSION:-0.2.0}
NAME="cloudstack-dns-technitium-$VERSION"
DIST="$HERE/dist/$NAME"
: "${JAVA_HOME:?set JAVA_HOME to a JDK 11}"
: "${CLOUDSTACK_TARGET_CP:?set CLOUDSTACK_TARGET_CP to the two deployed 4.23 jars}"

say() { echo "  $*"; }
die() { echo "RESULT: FAILED — $*" >&2; exit 1; }

say "building package classes"
( cd "$HERE/cloudstack-patches" && ./build.sh >/tmp/dist-package.log 2>&1 ) \
  || { tail -20 /tmp/dist-package.log; die "package build failed"; }
[ -d "$HERE/cloudstack-patches/build/classes" ] || die "package classes missing"

say "building plugin jar"
( cd "$HERE/technitium-plugin" && ./build.sh plugin >/tmp/dist-plugin.log 2>&1 ) \
  || { tail -20 /tmp/dist-plugin.log; die "plugin build failed"; }
PLUGIN_JAR="$HERE/technitium-plugin/build/plugin/cloud-plugin-dns-technitium-$VERSION.jar"
[ -f "$PLUGIN_JAR" ] || die "plugin jar missing at $PLUGIN_JAR"

say "assembling $DIST"
rm -rf "$DIST"
mkdir -p "$DIST/package" "$DIST/plugin" "$DIST/tools" "$DIST/docs"

cp -R "$HERE/cloudstack-patches/build/classes" "$DIST/package/classes"
cp "$HERE/cloudstack-patches/install/patch-manifest.txt" "$DIST/package/"
cp "$HERE/cloudstack-patches/install/apply-package-patches.sh" "$DIST/package/"
cp "$HERE/cloudstack-patches/install/test-installer.sh" "$DIST/package/" 2>/dev/null || true

cp "$PLUGIN_JAR" "$DIST/plugin/"
cp "$HERE/technitium-plugin/install-plugin.sh" "$DIST/plugin/"

for t in cs_api.py check-active-jobs.py reconcile-package-manifest.py; do
  [ -f "$HERE/tools/$t" ] && cp "$HERE/tools/$t" "$DIST/tools/"
done

for d in API-REFERENCE.md CATALOG-ZONES.md STATUS.md README.md PACKAGE-PATCH-REGISTER.md; do
  [ -f "$HERE/docs/$d" ] && cp "$HERE/docs/$d" "$DIST/docs/"; [ -f "$HERE/$d" ] && cp "$HERE/$d" "$DIST/docs/"
done

cp "$HERE/packaging/install.sh" "$DIST/install.sh"
chmod 0755 "$DIST/install.sh" "$DIST/package/apply-package-patches.sh" "$DIST/plugin/install-plugin.sh"

cat > "$DIST/VERSION" <<EOF
name=$NAME
version=$VERSION
cloudstack=4.23.0.0
built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
source=working-tree
EOF

say "writing MANIFEST.tsv"
python3 - "$DIST" <<'PY'
import hashlib, os, sys
dist = sys.argv[1]
rows = ["component\tsha256\ttarget\tpurpose"]
ledger = {
    "package/classes": "vendor jar: patched class entries",
    "package/patch-manifest.txt": "vendor jar: entry hashes and transitions",
    "package/apply-package-patches.sh": "vendor jar: atomic apply/check/rollback",
    "plugin/cloud-plugin-dns-technitium-%s.jar" % os.environ.get("VERSION", "0.2.0"): "management lib: complete plugin",
    "plugin/install-plugin.sh": "management lib: plugin apply/check/rollback",
    "tools/cs_api.py": "API helper (resolves credentials at runtime)",
    "tools/check-active-jobs.py": "async-job preflight",
    "tools/reconcile-package-manifest.py": "manifest drift check",
    "install.sh": "bundle entry point",
}
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()
for d, _, fs in os.walk(dist):
    for f in sorted(fs):
        p = os.path.join(d, f)
        rel = os.path.relpath(p, dist)
        if rel in ("MANIFEST.tsv", "SHA256SUMS"):
            continue
        purpose = ledger.get(rel, "documentation" if rel.startswith("docs/") else "bundle file")
        target = ""
        if rel.startswith("package/classes/"):
            target = "/usr/share/cloudstack-management/lib/cloudstack-4.23.0.0.jar"
        elif rel.startswith("plugin/") and rel.endswith(".jar"):
            target = "/usr/share/cloudstack-management/lib/" + os.path.basename(rel)
        rows.append("\t".join((rel, sha(p), target, purpose)))
open(os.path.join(dist, "MANIFEST.tsv"), "w").write("\n".join(rows) + "\n")
PY

say "writing SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then
  SUM="sha256sum"
else
  SUM="shasum -a 256"
fi
( cd "$DIST" && find . -type f ! -name SHA256SUMS -print0 \
    | sort -z | xargs -0 $SUM > SHA256SUMS )

say "creating tarball"
( cd "$HERE/dist" && tar czf "$NAME.tar.gz" "$NAME" )
echo "RESULT: DIST OK $HERE/dist/$NAME.tar.gz"
