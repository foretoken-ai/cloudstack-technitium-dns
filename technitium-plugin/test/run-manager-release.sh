#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# Manager-boundary release tests. This gate is separate because the real manager requires the
# exact CloudStack 4.23 target classpath; it never guesses with a local or live classpath.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# Source tree (technitium-plugin/{src,test}) or release bundle
# (plugin/{source,test}/technitium-plugin): stage a temp root with the src/ + test/ shape.
if [ -d "$HERE/../src/pure" ]; then
  ROOT="$(cd "$HERE/.." && pwd)"
else
  # The bundle keeps the unit's module roots one level flatter, and has carried both
  # .../technitium-plugin/src and .../technitium-plugin across revisions. Accept either.
  BUNDLE_SRC=""
  for candidate in "$HERE/../../source/technitium-plugin/src" "$HERE/../../source/technitium-plugin"; do
    if [ -d "$candidate/pure" ]; then BUNDLE_SRC="$(cd "$candidate" && pwd)"; break; fi
  done
  if [ -n "$BUNDLE_SRC" ]; then
    ROOT="$(mktemp -d "${TMPDIR:-/tmp}/dns-technitium-test.XXXXXX")"
    trap 'rm -rf "$ROOT"' EXIT
    ln -s "$BUNDLE_SRC" "$ROOT/src"
    ln -s "$HERE" "$ROOT/test"
  else
    echo 'RESULT: MANAGER RELEASE TESTS REFUSED — src/pure is not reachable from this runner.' >&2
    exit 1
  fi
fi
cd "$ROOT"
ROOT="$PWD"
TARGET_CP="${CLOUDSTACK_TARGET_CP:-}"

usable_jdk() {
  [ -n "${1:-}" ] && [ -x "${1:-}" ] && [ -n "${2:-}" ] && [ -x "${2:-}" ] \
    && "$1" -version >/dev/null 2>&1 && "$2" -version >/dev/null 2>&1
}

if [ -n "${JAVA_HOME:-}" ] && usable_jdk "$JAVA_HOME/bin/javac" "$JAVA_HOME/bin/java"; then
  JAVAC="$JAVA_HOME/bin/javac"; JAVA="$JAVA_HOME/bin/java"
elif usable_jdk "$(command -v javac 2>/dev/null || true)" "$(command -v java 2>/dev/null || true)"; then
  JAVAC="$(command -v javac)"; JAVA="$(command -v java)"
else
  echo 'RESULT: MANAGER RELEASE TESTS REFUSED — no working JDK 11 found; not a pass' >&2
  exit 1
fi

if [ -z "$TARGET_CP" ]; then
  echo 'RESULT: MANAGER RELEASE TESTS REFUSED — exact CloudStack 4.23 target classpath is unavailable; not a pass' >&2
  exit 1
fi

# CLOUDSTACK_TARGET_CP is a classpath: one or more entries separated by ':'. Validate every
# entry, not the joined string — `[ -e "a.jar:b.jar" ]` is false even when both jars exist, which
# made a correct multi-jar target classpath indistinguishable from an absent one.
IFS=':' read -r -a CP_ENTRIES <<< "$TARGET_CP"
for entry in "${CP_ENTRIES[@]}"; do
  if [ -z "$entry" ] || [ ! -e "$entry" ]; then
    echo "RESULT: MANAGER RELEASE TESTS REFUSED — target classpath entry '${entry}' does not exist; not a pass" >&2
    exit 1
  fi
done

OUT="$ROOT/build/manager-release"
rm -rf "$OUT"
mkdir -p "$OUT"
# The test body uses fake DAO/provider/native-unmanage seams and is safe to execute locally once this
# exact-target compile gate is available. Compile the real manager and overlay sources as part of the
# gate so a pure-only test cannot hide a manager boundary compilation regression.
SOURCES="$(find src/pure src/overlay/org/apache/cloudstack/dns/technitium -name '*.java' -not -name '._*' | sort)
 test/org/apache/cloudstack/dns/technitium/TechnitiumOwnershipManagerReleaseTest.java"
# shellcheck disable=SC2086
"$JAVAC" --release 11 -proc:none -Xlint:all -Werror -cp "$TARGET_CP" -d "$OUT" $SOURCES
"$JAVA" -cp "$OUT:$TARGET_CP" org.apache.cloudstack.dns.technitium.TechnitiumOwnershipManagerReleaseTest
echo 'RESULT: MANAGER RELEASE TESTS PASSED'
