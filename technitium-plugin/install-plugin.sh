#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# Install a complete Technitium plugin JAR with verified backup and automatic health rollback.
#
# Usage:
#   SOURCE=/path/plugin.jar JOB_CHECK_CMD=/path/check-active-jobs.py ./install-plugin.sh --install
#   JOB_CHECK_CMD=/path/check-active-jobs.py ./install-plugin.sh --check
#   JOB_CHECK_CMD=/path/check-active-jobs.py ./install-plugin.sh --rollback /var/backups/cloudstack/plugin-...
#
# The installer does not read credentials. JOB_CHECK_CMD must be a protected, API-backed
# command that prints exactly one integer. All mutable operations take an exclusive lock, stage
# inside the target filesystem, and restore only a checksum-verified pre-state.
set -euo pipefail

SOURCE="${SOURCE:-}"
TARGET="${TARGET:-/usr/share/cloudstack-management/lib/cloud-plugin-dns-technitium-0.2.0.jar}"
BACKUP_ROOT="${BACKUP_ROOT:-/var/backups/cloudstack}"
JOB_CHECK_CMD="${JOB_CHECK_CMD:-}"
SYSTEMCTL="${SYSTEMCTL:-systemctl}"
SERVICE="${SERVICE:-cloudstack-management}"
API_URL="${API_URL:-http://127.0.0.1:8080/client/api}"
API_WAIT_SECS="${API_WAIT_SECS:-180}"
MODE=""
ROLLBACK_DIR=""

usage() {
  echo "usage: $0 --check | --install | --rollback <backupdir>" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --check) MODE=check ;;
    --install) MODE=install ;;
    --rollback) ROLLBACK_DIR="${2:-}"; MODE=rollback; shift ;;
    *) usage ;;
  esac
  shift
done
[ -n "$MODE" ] || usage
[ "$MODE" != rollback ] || [ -n "$ROLLBACK_DIR" ] || usage

say() { echo "  $*"; }
die() { echo "RESULT: REFUSED — $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

TARGET_DIR=$(dirname "$TARGET")
TARGET_NAME=$(basename "$TARGET")
[ -d "$TARGET_DIR" ] || die "target directory is unavailable"

# The target directory is the required lock location and staging filesystem. A missing flock
# fails closed for mutation. --check is allowed to report target state when flock is absent.
if command -v flock >/dev/null 2>&1; then
  exec 9>"$TARGET_DIR/.technitium-plugin.lock" || die "cannot open plugin lock"
  if [ "$MODE" = check ]; then
    flock -n -s 9 || { echo "RESULT: REFUSED — another plugin operation is in progress"; exit 5; }
  else
    flock -n -x 9 || { echo "RESULT: REFUSED — another plugin operation is in progress"; exit 5; }
  fi
elif [ "$MODE" != check ]; then
  die "flock is unavailable"
fi

job_gate() {
  [ -n "$JOB_CHECK_CMD" ] || return 2
  active=$("$JOB_CHECK_CMD" 2>/dev/null | tr -d '[:space:]')
  case "$active" in ''|*[!0-9]*) return 2 ;; esac
  [ "$active" = 0 ] || return 1
  return 0
}
job_gate_or_refuse() {
  job_gate
  case $? in
    0) say "async jobs: 0" ;;
    1) die "async jobs are in flight" ;;
    *) die "cannot prove async-job idleness" ;;
  esac
}

api_code() {
  c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$API_URL" 2>/dev/null || true)
  case "$c" in 200|401|531) printf '%s' "$c" ;; *) printf '000' ;; esac
}
wait_for_api() {
  deadline=$(( $(date +%s) + API_WAIT_SECS ))
  while :; do
    API_CODE=$(api_code)
    [ "$API_CODE" != 000 ] && return 0
    [ "$(date +%s)" -ge "$deadline" ] && return 1
    sleep 2
  done
}

REQUIRED_ENTRIES='META-INF/cloudstack/technitium/module.properties
META-INF/cloudstack/technitium/spring-dns-technitium-context.xml
org/apache/cloudstack/dns/technitium/TechnitiumProvider.class
org/apache/cloudstack/dns/technitium/AuthoritativeDnsVerifier.class
org/apache/cloudstack/dns/technitium/OwnershipReleaseSequence.class
org/apache/cloudstack/dns/technitium/ReleasePendingReference.class
org/apache/cloudstack/dns/technitium/OwnershipReference.class
org/apache/cloudstack/dns/technitium/OwnershipMarker.class
org/apache/cloudstack/dns/technitium/OwnershipStatus.class
org/apache/cloudstack/dns/technitium/ZoneIdentity.class
org/apache/cloudstack/dns/technitium/ZoneOwnership.class
org/apache/cloudstack/dns/technitium/VerifyResult.class
org/apache/cloudstack/dns/technitium/TechnitiumOwnershipManager.class
org/apache/cloudstack/dns/technitium/TechnitiumOwnershipService.class
org/apache/cloudstack/dns/technitium/TechnitiumOwnershipResponse.class
org/apache/cloudstack/dns/technitium/GetTechnitiumZoneOwnershipCmd.class
org/apache/cloudstack/dns/technitium/ReconcileTechnitiumZoneOwnershipCmd.class
org/apache/cloudstack/dns/technitium/RotateTechnitiumZoneOwnershipCmd.class
org/apache/cloudstack/dns/technitium/RepairTechnitiumZoneOwnershipCmd.class
org/apache/cloudstack/dns/technitium/ReleaseTechnitiumZoneOwnershipCmd.class'
verify_complete_jar() {
  jar_file="$1"
  unzip -tq "$jar_file" >/dev/null 2>&1 || return 1
  while IFS= read -r entry; do
    unzip -p "$jar_file" "$entry" >/dev/null 2>&1 || return 1
  done <<EOF
$REQUIRED_ENTRIES
EOF
}

STAGE=""
cleanup() {
  case "${STAGE:-}" in "$TARGET_DIR"/.technitium-plugin.*) rm -f "$STAGE" ;; esac
  STAGE=""
}
trap cleanup EXIT
stage_file() {
  STAGE=$(mktemp "$TARGET_DIR/.technitium-plugin.XXXXXX") || return 1
  cp "$1" "$STAGE" || return 1
  chown root:root "$STAGE" || return 1
  chmod 0644 "$STAGE" || return 1
  [ "$(sha_of "$STAGE")" = "$(sha_of "$1")" ]
}

# restore_from verifies both the archive and the recorded byte hash before it writes a byte. It
# stages inside TARGET_DIR so the replacement is one rename operation.
restore_from() {
  backup="$1"
  prior="$backup/$TARGET_NAME"
  record="$backup/SHA256SUM"
  [ -f "$prior" ] && [ -f "$record" ] || return 1
  want=$(awk -v n="$TARGET_NAME" '$2 == n {print $1; exit}' "$record" 2>/dev/null)
  case "$want" in ????????*) ;; *) return 1 ;; esac
  [ ${#want} -eq 64 ] || return 1
  case "$want" in *[!0-9a-fA-F]*) return 1 ;; esac
  [ "$(sha_of "$prior")" = "$want" ] || return 1
  unzip -tq "$prior" >/dev/null 2>&1 || return 1
  stage_file "$prior" || return 1
  [ "$(sha_of "$STAGE")" = "$want" ] || return 1
  sync
  mv -f "$STAGE" "$TARGET" || return 1
  STAGE=""
  [ "$(sha_of "$TARGET")" = "$want" ] && unzip -tq "$TARGET" >/dev/null 2>&1
}

restore_absent_from() {
  backup="$1"
  record="$backup/SHA256SUM"
  [ -f "$record" ] || return 1
  [ ! -e "$backup/$TARGET_NAME" ] || return 1
  [ "$(wc -l < "$record" | tr -d '[:space:]')" = 1 ] || return 1
  [ "$(cat "$record")" = "ABSENT  $TARGET_NAME" ] || return 1
  # An unlink is atomic. Create the temporary file in TARGET_DIR first so a valid ABSENT
  # rollback still refuses when the target filesystem cannot safely stage an operation.
  STAGE=$(mktemp "$TARGET_DIR/.technitium-plugin.absent.XXXXXX") || return 1
  rm -f "$STAGE" || return 1
  STAGE=""
  rm -f "$TARGET" || return 1
  [ ! -e "$TARGET" ]
}

restore_pre_state() {
  backup="$1"
  if [ -f "$backup/SHA256SUM" ] && [ "$(cat "$backup/SHA256SUM")" = "ABSENT  $TARGET_NAME" ]; then
    restore_absent_from "$backup"
  else
    restore_from "$backup"
  fi
}

if [ "$MODE" = check ]; then
  [ -r "$TARGET" ] || die "target plugin JAR is unavailable"
  unzip -tq "$TARGET" >/dev/null 2>&1 || die "target plugin JAR is corrupt"
  say "target archive: valid"
  say "target sha256=$(sha_of "$TARGET")"
  echo "RESULT: PLUGIN CHECK OK"
  exit 0
fi

job_gate_or_refuse

if [ "$MODE" = rollback ]; then
  [ -d "$ROLLBACK_DIR" ] || die "rollback directory is unavailable"
  if ! restore_pre_state "$ROLLBACK_DIR"; then
    die "backup cannot be restored byte-for-byte"
  fi
  "$SYSTEMCTL" restart "$SERVICE" || { echo "RESULT: FAILED — restored plugin but restart failed"; exit 4; }
  wait_for_api || { echo "RESULT: FAILED — restored plugin but API liveness failed"; exit 4; }
  say "API liveness: $API_CODE"
  echo "RESULT: PLUGIN ROLLED BACK backup=$(basename "$ROLLBACK_DIR")"
  exit 0
fi

[ -n "$SOURCE" ] && [ -r "$SOURCE" ] || die "SOURCE must name the complete plugin JAR"
verify_complete_jar "$SOURCE" || die "source plugin JAR is incomplete or corrupt"
new=$(sha_of "$SOURCE")
if [ -f "$TARGET" ]; then
  unzip -tq "$TARGET" >/dev/null 2>&1 || die "existing plugin JAR is corrupt"
  old=$(sha_of "$TARGET")
  if [ "$old" = "$new" ]; then
    echo "RESULT: PLUGIN NOTHING TO DO sha256=$new"
    exit 0
  fi
else
  old="ABSENT"
fi

mkdir -p "$BACKUP_ROOT" || die "backup root is unavailable"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
backup=$(mktemp -d "$BACKUP_ROOT/plugin-$stamp.XXXXXX") || die "cannot create backup directory"
chmod 0700 "$backup"
if [ "$old" != ABSENT ]; then
  cp -a "$TARGET" "$backup/$TARGET_NAME" || die "backup copy failed"
  [ "$(sha_of "$backup/$TARGET_NAME")" = "$old" ] || die "backup hash verification failed"
  printf '%s  %s\n' "$old" "$TARGET_NAME" > "$backup/SHA256SUM"
else
  printf 'ABSENT  %s\n' "$TARGET_NAME" > "$backup/SHA256SUM"
fi

stage_file "$SOURCE" || die "staged plugin integrity verification failed"
[ "$(sha_of "$STAGE")" = "$new" ] || die "staged plugin digest differs"
verify_complete_jar "$STAGE" || die "staged plugin JAR is incomplete"
sync
mv -f "$STAGE" "$TARGET" || die "plugin swap failed"
STAGE=""

rollback_now() {
  say "plugin post-swap check failed; restoring verified pre-state"
  if ! restore_pre_state "$backup"; then
    echo "RESULT: FAILED — verified plugin restoration failed backup=$(basename "$backup")" >&2
    exit 4
  fi
  "$SYSTEMCTL" restart "$SERVICE" || { echo "RESULT: FAILED — restoration restart failed" >&2; exit 4; }
  wait_for_api || { echo "RESULT: FAILED — restoration API liveness failed" >&2; exit 4; }
  echo "RESULT: PLUGIN ROLLED BACK backup=$(basename "$backup")"
  exit 3
}

verify_complete_jar "$TARGET" || rollback_now
[ "$(sha_of "$TARGET")" = "$new" ] || rollback_now
"$SYSTEMCTL" restart "$SERVICE" || rollback_now
wait_for_api || rollback_now
say "API liveness: $API_CODE"
echo "RESULT: PLUGIN APPLIED sha256=$new backup=$(basename "$backup")"
