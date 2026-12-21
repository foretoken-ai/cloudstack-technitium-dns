#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# Central installer for the Technitium DNS provider bundle (CloudStack 4.23.0.0).
#
# One entry point for both artefacts, in the only safe order:
#   1. vendor-jar patch set   (apply, verified, no restart)
#   2. complete plugin JAR    (apply, restart, health gate)
#
# Usage (as root):
#   JOB_CHECK_CMD=/path/to/job-check ./install.sh --check
#   JOB_CHECK_CMD=/path/to/job-check ./install.sh --apply
#   ./install.sh --rollback <package-backup-dir> <plugin-backup-dir>
#
# JOB_CHECK_CMD must be a protected, API-backed command that prints exactly one integer.
# The bundle never contains a credential and never reads one.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
EXPECTED_VERSION="4.23.0.0"
JOB_CHECK_CMD="${JOB_CHECK_CMD:-}"
SYSTEMCTL="${SYSTEMCTL:-systemctl}"
SERVICE="${SERVICE:-cloudstack-management}"
API_URL="${API_URL:-http://127.0.0.1:8080/client/api}"
API_WAIT_SECS="${API_WAIT_SECS:-180}"
PACKAGE_DIR="$HERE/package"
PLUGIN_DIR="$HERE/plugin"
PLUGIN_JAR=$(ls "$PLUGIN_DIR"/cloud-plugin-dns-technitium-*.jar 2>/dev/null | head -1 || true)
MODE=""
PKG_ROLLBACK=""
PLUGIN_ROLLBACK=""

usage() {
  echo "usage: $0 --check | --apply | --rollback <package-backup-dir> <plugin-backup-dir>" >&2
  exit 2
}

say() { echo "  $*"; }
die() { echo; echo "RESULT: REFUSED — $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --check) MODE=check ;;
    --apply) MODE=apply ;;
    --rollback) MODE=rollback; PKG_ROLLBACK="${2:-}"; PLUGIN_ROLLBACK="${3:-}"; shift 2 ;;
    *) usage ;;
  esac
  shift
done
[ -n "$MODE" ] || usage
if [ "$MODE" = rollback ]; then
  [ -n "$PKG_ROLLBACK" ] && [ -n "$PLUGIN_ROLLBACK" ] || usage
fi

verify_bundle() {
  [ -f "$HERE/SHA256SUMS" ] || die "bundle is incomplete: SHA256SUMS missing"
  ( cd "$HERE" && sha256sum -c SHA256SUMS >/dev/null 2>&1 ) \
    || die "bundle checksum mismatch — re-copy the bundle"
  [ -n "$PLUGIN_JAR" ] || die "plugin jar missing from bundle"
  say "bundle checksums: OK"
}

preflight() {
  [ "$(id -u)" = "0" ] || die "run as root (sudo)"
  verify_bundle
  command -v unzip >/dev/null 2>&1 || die "unzip is required"
  command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
  local got jar
  got=$(cloudstack-version 2>/dev/null | head -1 || true)
  if [ -z "${got:-}" ] || [ "$got" = "unknown" ]; then
    jar=$(ls /usr/share/cloudstack-management/lib/cloudstack-4.23*.jar 2>/dev/null | head -1 || true)
    [ -n "${jar:-}" ] || die "no cloudstack 4.23 management jar found"
    got=$(unzip -p "$jar" META-INF/MANIFEST.MF 2>/dev/null | tr -d '\r' \
      | awk -F': ' '/^Implementation-Version:/{print $2; exit}')
  fi
  [ "$got" = "$EXPECTED_VERSION" ] || die "CloudStack $EXPECTED_VERSION required, found '${got:-unknown}'"
  [ -f /usr/share/cloudstack-management/lib/cloudstack-$EXPECTED_VERSION.jar ] \
    || die "management jar cloudstack-$EXPECTED_VERSION.jar missing"
  [ -f /usr/share/cloudstack-common/lib/cloudstack-utils.jar ] \
    || die "cloudstack-utils.jar missing"
  [ -n "$JOB_CHECK_CMD" ] || die "JOB_CHECK_CMD is required: an API-backed command printing one integer"
  local jobs
  jobs=$("$JOB_CHECK_CMD" 2>/dev/null | tr -d '[:space:]')
  case "$jobs" in
    ''|*[!0-9]*) die "job preflight did not return a number (got '${jobs}')" ;;
  esac
  [ "$jobs" = "0" ] || die "async jobs are in flight ($jobs)"
  say "CloudStack $got; async jobs: 0"
}

api_code() {
  local c
  c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$API_URL" 2>/dev/null || true)
  case "$c" in 200|401|531) printf '%s' "$c" ;; *) printf '000' ;; esac
}

wait_for_api() {
  local deadline
  deadline=$(( $(date +%s) + API_WAIT_SECS ))
  while :; do
    [ "$(api_code)" != "000" ] && return 0
    [ "$(date +%s)" -ge "$deadline" ] && return 1
    sleep 2
  done
}

post_verify() {
  local code
  code=$(api_code)
  [ "$code" != "000" ] || die "management API did not answer after restart"
  say "API liveness: $code"
  $SYSTEMCTL is-active --quiet "$SERVICE" || die "service $SERVICE is not active"
  say "service: active"

  local log=/var/log/cloudstack/management/management-server.log
  if [ -f "$log" ]; then
    local since
    since=$(grep -n 'Starting module \[technitium\]' "$log" | tail -1 | cut -d: -f1 || true)
    if [ -n "${since:-}" ]; then
      local slice
      slice=$(tail -n +"$since" "$log")
      if printf '%s' "$slice" | grep -qE 'ClassNotFoundException|NoClassDefFoundError|NoSuchMethodError|BeanCreationException'; then
        printf '%s\n' "$slice" | grep -E 'ClassNotFoundException|NoClassDefFoundError|NoSuchMethodError|BeanCreationException' | head -3
        die "class-loading failure after the technitium module start"
      fi
      say "module: technitium started, no class-loading errors"
    else
      die "technitium module did not start"
    fi
  fi
}

case "$MODE" in
  check)
    preflight
    say "package state:"
    BUILD_DIR="$PACKAGE_DIR/classes" MANIFEST="$PACKAGE_DIR/patch-manifest.txt" \
      JOB_CHECK_CMD="$JOB_CHECK_CMD" bash "$PACKAGE_DIR/apply-package-patches.sh" --check
    say "plugin state:"
    SOURCE="$PLUGIN_JAR" JOB_CHECK_CMD="$JOB_CHECK_CMD" bash "$PLUGIN_DIR/install-plugin.sh" --check
    echo "RESULT: BUNDLE CHECK OK"
    ;;
  apply)
    preflight
    say "1/2 package patches"
    out=$(BUILD_DIR="$PACKAGE_DIR/classes" MANIFEST="$PACKAGE_DIR/patch-manifest.txt" \
      JOB_CHECK_CMD="$JOB_CHECK_CMD" bash "$PACKAGE_DIR/apply-package-patches.sh" --apply 2>&1) \
      || { printf '%s\n' "$out"; die "package patch apply failed"; }
    printf '%s\n' "$out" | grep -E 'RESULT:|rollback:' || true
    pkg_rollback=$(printf '%s\n' "$out" | sed -n 's/.*rollback: //p' | tail -1)

    say "2/2 plugin jar"
    if ! out2=$(SOURCE="$PLUGIN_JAR" JOB_CHECK_CMD="$JOB_CHECK_CMD" \
        bash "$PLUGIN_DIR/install-plugin.sh" --install 2>&1); then
      printf '%s\n' "$out2"
      if [ -n "${pkg_rollback:-}" ] && [ -d "${pkg_rollback:-}" ]; then
        say "restoring package pre-state $pkg_rollback"
        bash "$PACKAGE_DIR/apply-package-patches.sh" --rollback "$pkg_rollback" >/dev/null 2>&1 || true
      fi
      die "plugin install failed; package restored where possible"
    fi
    printf '%s\n' "$out2" | grep -E 'RESULT:|backup=' || true

    post_verify
    echo "RESULT: BUNDLE APPLIED"
    ;;
  rollback)
    [ "$(id -u)" = "0" ] || die "run as root (sudo)"
    verify_bundle
    say "restoring plugin"
    bash "$PLUGIN_DIR/install-plugin.sh" --rollback "$PLUGIN_ROLLBACK"
    say "restoring package patches"
    bash "$PACKAGE_DIR/apply-package-patches.sh" --rollback "$PKG_ROLLBACK" --restart
    echo "RESULT: BUNDLE ROLLED BACK"
    ;;
esac
