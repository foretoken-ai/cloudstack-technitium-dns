#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# S1 test runner — ownership primitives.
#
# Compiles ONLY src/pure. That boundary is the point: when S2 adds DnsZone/DnsZoneVO to
# src/overlay, this runner must still compile with no CloudStack classpath. If it ever needs a
# management server to run, the primitives are not separable and the design has leaked.
#
# Every gate distinguishes "clean" from "could not check". A grep against a missing path exits
# 2, and treating that as success is how a gate becomes decoration.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)" || exit 1
# Two layouts exist: the source tree (technitium-plugin/{src,test}) and the source-only release
# bundle (plugin/{source,test}/technitium-plugin). Resolve both and stage a temporary root with
# the same src/ + test/ shape, so every check below stays layout-agnostic and the bundled suite
# is runnable where it ships.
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
    ROOT="$(mktemp -d "${TMPDIR:-/tmp}/dns-technitium-test.XXXXXX")" || exit 1
    trap 'rm -rf "$ROOT"' EXIT
    ln -s "$BUNDLE_SRC" "$ROOT/src"
    ln -s "$HERE" "$ROOT/test"
  else
    echo "  FAIL — cannot locate src/pure from $HERE in either layout" >&2
    exit 1
  fi
fi
cd "$ROOT" || exit 1
ROOT="$PWD"
OUT=build
rc=0

fail() { echo "  FAIL — $*"; rc=1; }
ok()   { echo "  ok   $*"; }

# ---------------------------------------------------------------- toolchain discovery
# Prefer an explicit JAVA_HOME, then PATH. Never assume a Homebrew prefix.
if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ] && [ -x "$JAVA_HOME/bin/java" ]; then
  JAVAC="$JAVA_HOME/bin/javac"; JAVA="$JAVA_HOME/bin/java"; SRC="JAVA_HOME"
elif command -v javac >/dev/null 2>&1 && command -v java >/dev/null 2>&1; then
  JAVAC="$(command -v javac)"; JAVA="$(command -v java)"; SRC="PATH"
else
  echo "  FAIL — no JDK found. Set JAVA_HOME to a JDK 11+ or put javac/java on PATH."
  exit 1
fi
JV=$("$JAVAC" -version 2>&1 | sed 's/javac //')
echo "  toolchain: javac $JV (from $SRC)"

# grep gate: 0 = match found, 1 = no match, 2+ = error.
scan() {
  local description="$1" pattern="$2" path="$3" mode="$4" hits code
  if [ ! -e "$path" ]; then fail "$description: path '$path' does not exist"; return; fi
  hits=$(grep -rE "$pattern" "$path" 2>/dev/null); code=$?
  case "$mode" in
    must-absent)
      if [ $code -eq 1 ]; then ok "$description"
      elif [ $code -eq 0 ]; then fail "$description"; printf '        %s\n' "$hits"
      else fail "$description: grep failed (exit $code)"; fi ;;
    must-present)
      if [ $code -eq 0 ]; then ok "$description"
      elif [ $code -eq 1 ]; then fail "$description: not found"
      else fail "$description: grep failed (exit $code)"; fi ;;
  esac
}

echo
echo "=== purity: the pure module has no CloudStack dependency ==="
[ -d "$ROOT/src/pure" ] || { echo "  FAIL — src/pure missing at $ROOT"; exit 1; }
scan "no org.apache.cloudstack.* or com.cloud.* imports" \
     "^import +(org\.apache\.cloudstack\.|com\.cloud\.)" "src/pure/" must-absent
scan "no logging framework imported" \
     "^import +(org\.apache\.logging|org\.slf4j|org\.apache\.log4j)" "src/pure/" must-absent
scan "no HTTP client imported" \
     "^import +(java\.net\.|org\.apache\.http|okhttp)" "src/pure/" must-absent

echo
echo "=== crypto review ==="
scan "MAC comparison uses MessageDigest.isEqual" \
     "MessageDigest\.isEqual" "src/pure/org/apache/cloudstack/dns/technitium/ZoneOwnership.java" must-present
scan "no Arrays.equals in the pure module" \
     "Arrays\.equals" "src/pure/" must-absent
scan "no String.equals on a MAC value" \
     "macText\.equals|mac\(\)\.equals" "src/pure/" must-absent
scan "domain separator is applied to the payload" \
     "DOMAIN_SEPARATOR" "src/pure/org/apache/cloudstack/dns/technitium/ZoneOwnership.java" must-present

echo
echo "=== compile (--release 11, matching the management server target) ==="
rm -rf "$OUT" && mkdir -p "$OUT"
SOURCES="$(find src/pure -name '*.java' -not -name '._*' | sort)
test/org/apache/cloudstack/dns/technitium/OwnershipTest.java"
[ -z "$SOURCES" ] && { echo "  FAIL — no sources found"; exit 1; }
COMPILE_LOG=$(mktemp)
if ! "$JAVAC" --release 11 -Xlint:all -Werror -d "$OUT" $SOURCES 2>"$COMPILE_LOG"; then
  echo "  FAIL — compilation error"; sed 's/^/        /' "$COMPILE_LOG"; rm -f "$COMPILE_LOG"; exit 1
fi
rm -f "$COMPILE_LOG"
ok "compiled $(echo "$SOURCES" | wc -l | tr -d ' ') files, zero warnings, no CloudStack classpath"

echo
echo "=== S1 suite ==="
"$JAVA" -cp "$OUT" org.apache.cloudstack.dns.technitium.OwnershipTest || rc=1

echo
if [ $rc -eq 0 ]; then echo "RESULT: S1 PASSED"; else echo "RESULT: S1 FAILED"; fi
exit $rc
