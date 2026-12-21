#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# Download the official Apache CloudStack 4.23.0.0 Debian packages, verify them against pinned
# SHA-256 digests, extract the management-server libraries, and write an explicit classpath
# (one jar per entry; the manager-release suite refuses wildcards) to .cloudstack/classpath.
#
#   bash scripts/fetch-cloudstack-jars.sh            # into ./.cloudstack (git-ignored)
#   CLOUDSTACK_CACHE=/some/dir bash scripts/...      # reuse a download cache (CI)
#
# Needs: curl, ar (binutils / macOS), tar with xz support.
set -euo pipefail

VERSION=4.23.0.0
BASE="https://download.cloudstack.org/ubuntu/dists/noble/4.23/pool"
expected_sha256() {
  case "$1" in
    cloudstack-common)     echo bdad2a4905334eea711c006f1d1c24409d53a20b0e02e9f5249c2e28a50a7c54 ;;
    cloudstack-management) echo 450e1289b2729672491904f88065df63472c6578640dac908bc8f72b0a978794 ;;
  esac
}

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/.cloudstack"
CACHE="${CLOUDSTACK_CACHE:-$OUT/debs}"
mkdir -p "$OUT" "$CACHE"

sha256_of() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

for pkg in cloudstack-common cloudstack-management; do
  deb="$CACHE/${pkg}_${VERSION}_all.deb"
  if [ ! -f "$deb" ] || [ "$(sha256_of "$deb")" != "$(expected_sha256 "$pkg")" ]; then
    echo "  downloading $pkg $VERSION"
    curl -fsSL --retry 3 -o "$deb.part" "$BASE/${pkg}_${VERSION}_all.deb"
    mv "$deb.part" "$deb"
  fi
  got="$(sha256_of "$deb")"
  [ "$got" = "$(expected_sha256 "$pkg")" ] || { echo "RESULT: REFUSED — $pkg sha256 mismatch" >&2; exit 1; }
  echo "  ok   $pkg sha256 verified"
  work="$OUT/extract-$pkg"; rm -rf "$work"; mkdir -p "$work/root"
  ( cd "$work" && ar x "$deb" && tar -xf data.tar.* -C root ./usr/share 2>/dev/null || tar -xf data.tar.* -C root )
done

find "$OUT"/extract-*/root/usr/share/cloudstack-management/lib "$OUT"/extract-*/root/usr/share/cloudstack-common/lib \
  -maxdepth 1 -name '*.jar' | sort | paste -sd: - > "$OUT/classpath"
n=$(tr ':' '\n' < "$OUT/classpath" | grep -c .)
[ "$n" -ge 2 ] || { echo "RESULT: REFUSED — expected CloudStack jars, found $n" >&2; exit 1; }
echo "RESULT: OK — $n jars, classpath in .cloudstack/classpath"
