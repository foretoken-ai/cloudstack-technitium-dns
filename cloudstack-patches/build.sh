#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# Compile the six package-owned CloudStack classes against the exact target installation.
# This script never edits a JAR or the patch manifest; it prints hashes for deliberate review.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$PWD"
REMOTE=""
if [ "${1:-}" = "--remote" ]; then
  REMOTE="${2:-}"
  [ -n "$REMOTE" ] || { echo "--remote requires user@host" >&2; exit 2; }
fi
OUT="$ROOT/build/classes"
rm -rf "$ROOT/build"
mkdir -p "$OUT"

require_java11() {
  local javac_path="$1" version
  [ -x "$javac_path" ] || { echo "Java 11 javac is unavailable" >&2; exit 1; }
  version=$("$javac_path" -version 2>&1)
  case "$version" in
    "javac 11."*) echo "  toolchain: $version" ;;
    *) echo "Java 11 javac required; selected compiler is not Java 11" >&2; exit 1 ;;
  esac
}

if [ -n "$REMOTE" ]; then
  REMOTE_JAVA_HOME="${REMOTE_JAVA_HOME:-/usr/lib/jvm/java-11-openjdk-amd64}"
  STAGE="/tmp/dns-technitium-package-$$"
  cleanup_remote_stage() {
    local status=$?
    if ! ssh -o BatchMode=yes "$REMOTE" "rm -rf '$STAGE' && test ! -e '$STAGE'" >/dev/null 2>&1; then
      echo "remote package build staging cleanup could not be verified" >&2
      status=1
    fi
    trap - EXIT
    if [ "$status" -ne 0 ]; then
      exit "$status"
    fi
  }
  trap cleanup_remote_stage EXIT
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$REMOTE" "test ! -e '$STAGE' && (umask 077; mkdir -m 700 '$STAGE' && mkdir -m 700 '$STAGE/src' '$STAGE/test' '$STAGE/out')"
  ssh -o BatchMode=yes "$REMOTE" "version=\$('${REMOTE_JAVA_HOME}/bin/javac' -version 2>&1); case \"\$version\" in javac\\ 11.*) echo \"  toolchain: \$version\";; *) echo \"Java 11 javac required on target\" >&2; exit 1;; esac"
  tar czf - --exclude='._*' --exclude='.DS_Store' src test/org/apache/cloudstack/dns/ProvisioningStageClassificationTest.java \
    | ssh -o BatchMode=yes "$REMOTE" "tar xzf - -C '$STAGE'"
  ssh -o BatchMode=yes "$REMOTE" "export JAVA_HOME='$REMOTE_JAVA_HOME'; export PATH=\"\$JAVA_HOME/bin:\$PATH\"; cd '$STAGE' && javac --release 11 -proc:none -Xlint:all -Werror \
    -cp '/usr/share/cloudstack-management/lib/*:/usr/share/cloudstack-common/lib/*' \
    -d out \$(find src -name '*.java' -not -name '._*' | sort)"
  ssh -o BatchMode=yes "$REMOTE" "export JAVA_HOME='$REMOTE_JAVA_HOME'; export PATH=\"\$JAVA_HOME/bin:\$PATH\"; cd '$STAGE' && mkdir -m 700 test-out && javac --release 11 -proc:none -Xlint:all -Werror \
    -cp 'out:/usr/share/cloudstack-management/lib/*:/usr/share/cloudstack-common/lib/*' \
    -d test-out test/org/apache/cloudstack/dns/ProvisioningStageClassificationTest.java && \
    java -cp 'test-out:out:/usr/share/cloudstack-management/lib/*:/usr/share/cloudstack-common/lib/*' \
    org.apache.cloudstack.dns.ProvisioningStageClassificationTest"
  scp -q -r "$REMOTE:$STAGE/out/." "$OUT/"
  cleanup_remote_stage
else
  # An exact target classpath may be supplied directly (the deployed 4.23 jars copied off a
  # management host); otherwise this must run on the management server itself. Never guess a
  # local or historical classpath.
  if [ -n "${CLOUDSTACK_TARGET_CP:-}" ]; then
    CP="${CLOUDSTACK_TARGET_CP}"
  else
    [ -d /usr/share/cloudstack-management/lib ] || {
      echo "Run on a management server, pass --remote user@host, or set CLOUDSTACK_TARGET_CP." >&2
      exit 1
    }
    CP='/usr/share/cloudstack-management/lib/*:/usr/share/cloudstack-common/lib/*'
  fi
  if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
    JAVAC="$JAVA_HOME/bin/javac"
    JAVA="$JAVA_HOME/bin/java"
  else
    JAVAC="$(command -v javac || true)"
    JAVA="$(command -v java || true)"
  fi
  require_java11 "$JAVAC"
  "$JAVAC" --release 11 -proc:none -Xlint:all -Werror \
    -cp "$CP" \
    -d "$OUT" $(find src -name '*.java' -not -name '._*' | sort)
fi

# The compiler also emits unchanged nested types from DnsZone.java. They stay at their target
# baseline bytes and are deliberately not package overlays. Export only the manifest-controlled
# candidates so reconciliation proves the exact 16-entry runtime payload, not incidental output.
EXPECTED="$ROOT/build/manifest-entries.txt"
sed -n 's/^patch\.[0-9][0-9]*\.entry[[:space:]]*=[[:space:]]*//p' \
  "$ROOT/install/patch-manifest.txt" | sort -u > "$EXPECTED"
[ "$(wc -l < "$EXPECTED" | tr -d ' ')" = 16 ] || {
  echo "patch manifest must declare exactly 16 package entries" >&2; exit 1;
}
find "$OUT" -type f -name '*.class' | while read -r class; do
  relative=${class#"$OUT/"}
  grep -Fxq "$relative" "$EXPECTED" || rm -f "$class"
done
while read -r entry; do
  [ -f "$OUT/$entry" ] || { echo "expected compiler output missing: $entry" >&2; exit 1; }
done < "$EXPECTED"

if [ -z "$REMOTE" ]; then
  TEST_OUT="$ROOT/build/test-classes"
  mkdir -p "$TEST_OUT"
  "$JAVAC" --release 11 -proc:none -Xlint:all -Werror \
    -cp "$OUT:$CP" \
    -d "$TEST_OUT" test/org/apache/cloudstack/dns/ProvisioningStageClassificationTest.java \
                     test/org/apache/cloudstack/dns/GatewayProbeTest.java
  "$JAVA" -cp "$TEST_OUT:$OUT:$CP" \
    org.apache.cloudstack.dns.ProvisioningStageClassificationTest
  "$JAVA" -cp "$TEST_OUT:$OUT:$CP" \
    org.apache.cloudstack.dns.GatewayProbeTest
fi

echo "Compiled class hashes (copy into patch-manifest.txt only after semantic review):"
find "$OUT" -name '*.class' -type f | sort | while read -r class; do
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$class"
  else
    shasum -a 256 "$class"
  fi
done
