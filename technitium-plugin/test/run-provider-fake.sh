#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# Compile the real TechnitiumProvider against test-only compatibility types and run its loopback
# fake-Technitium provisioning suite. No CloudStack JAR, credential, or external endpoint is used.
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
    echo 'RESULT: PROVIDER FAKE TESTS FAILED — src/pure is not reachable from this runner.' >&2
    exit 1
  fi
fi
cd "$ROOT"
ROOT="$PWD"
OUT="$ROOT/build/provider-fake"

usable_jdk() {
  [ -x "$1" ] && [ -x "$2" ] || return 1
  local javac_version java_version
  javac_version=$("$1" -version 2>&1) || return 1
  java_version=$("$2" -version 2>&1) || return 1
  case "$javac_version" in
    javac\ 1[1-9]*|javac\ [2-9]*) ;;
    *) return 1 ;;
  esac
  case "$java_version" in
    *version*) ;;
    *) return 1 ;;
  esac
}

if [ -n "${JAVA_HOME:-}" ] && usable_jdk "$JAVA_HOME/bin/javac" "$JAVA_HOME/bin/java"; then
  JAVAC="$JAVA_HOME/bin/javac"; JAVA="$JAVA_HOME/bin/java"
elif usable_jdk "$(command -v javac 2>/dev/null || true)" "$(command -v java 2>/dev/null || true)"; then
  JAVAC="$(command -v javac)"; JAVA="$(command -v java)"
else
  echo 'RESULT: PROVIDER FAKE TESTS FAILED — no working JDK found. Set JAVA_HOME to a JDK 11+.' >&2
  exit 1
fi

echo "  toolchain: $($JAVAC -version 2>&1)"
rm -rf "$OUT"
mkdir -p "$OUT"
SOURCES="$(find src/pure test/fake-cloudstack -name '*.java' -not -name '._*' | sort)
src/overlay/org/apache/cloudstack/dns/technitium/AuthoritativeDnsVerifier.java
src/overlay/org/apache/cloudstack/dns/technitium/TechnitiumProvider.java
test/org/apache/cloudstack/dns/technitium/TechnitiumProviderProvisioningTest.java"
# shellcheck disable=SC2086
"$JAVAC" --release 11 --add-modules jdk.httpserver -proc:none -Xlint:all -Werror -d "$OUT" $SOURCES
"$JAVA" --add-modules jdk.httpserver -cp "$OUT" org.apache.cloudstack.dns.technitium.TechnitiumProviderProvisioningTest
echo 'RESULT: PROVIDER FAKE TESTS PASSED'
