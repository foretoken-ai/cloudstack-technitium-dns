#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# apply-package-patches.sh — atomic, manifest-driven patch of the CloudStack management JAR.
#
# Replaces five separate class installers with one operation, because five independent runs can
# leave an unrecorded mixed state that nothing can reason about afterwards.
#
# Invariants this script enforces:
#   1. The JAR must match the manifest baseline. Unknown bytecode is a REFUSAL, not a warning.
#   2. The live JAR is never modified in place: a copy is patched, verified, then swapped.
#   3. The entry count must be unchanged — a patched JAR that gained or lost entries is corrupt.
#   4. Every patched entry is re-hashed after injection and compared to the manifest.
#   5. The pre-change JAR is backed up and the backup hash is verified before the swap.
#
# Hardening properties (each is a gate; every refusal exits non-zero and changes nothing):
#   G1 ATOMIC SWAP.  The staging directory is created *inside* the target's directory, so the
#      final mv is a rename(2) on one filesystem. mktemp -d in /tmp is NOT used: on a host where
#      /tmp is a separate filesystem, mv there is copy+delete, and a crash mid-copy leaves a
#      truncated management JAR. Restore-from-backup uses the same technique.
#   G2 AUTO-ROLLBACK. If the API does not answer after --restart, or if post-swap verification
#      fails, the verified backup is restored and the service restarted automatically. The
#      operator is not handed a command to type while the estate is down.
#   G3 VERIFIED ROLLBACK. A missing, malformed or mismatched SHA256SUM in the backup directory
#      is a REFUSAL. An unverified backup is not a rollback source.
#   G4 CONCURRENCY.  An exclusive flock on this script: two runs cannot interleave. --check takes
#      a shared lock and refuses while an apply is in progress. Missing flock is fail-closed for
#      mutating modes.
#   G5 JOB PREFLIGHT. Refuses while the supplied CloudStack API job check reports work in flight.
#      The installer has no database access; a missing or failed API check is a refusal.
#   G6 FULL POST-SWAP VERIFICATION. All manifest entries re-hashed against patched_sha256, plus
#      entry count, plus `unzip -t`, plus API liveness.
#
# Usage:
#   ./apply-package-patches.sh --check                 # read-only; reports state, changes nothing
#   ./apply-package-patches.sh --apply                 # patch, verify, back up, swap
#   ./apply-package-patches.sh --apply --restart       # ...and restart, with auto-rollback on failure
#   ./apply-package-patches.sh --rollback <backupdir>  # restore a previous JAR (verified)
#   ./apply-package-patches.sh --rollback <dir> --restart
#
# Exit codes:
#   0  applied, or nothing to do, or restored
#   1  REFUSED by a precondition (nothing changed)
#   2  usage error
#   3  applied, then automatically rolled back (the live JAR is the backup again)
#   4  rollback failed or the API did not return after rollback — manual attention required
#   5  another run holds the lock
#
# Environment knobs (optional; defaults are the production values). These exist so the installer
# can be exercised against copies under /tmp — see test-installer.sh:
#   MANIFEST, JAR, BACKUP_ROOT, BUILD_DIR
#   JOB_CHECK_CMD command that prints the number of in-flight user jobs using the CloudStack API
#                 (required for --apply/--rollback; no direct SQL is performed)
#   API_URL       liveness probe target
#   SYSTEMCTL     service manager binary
#   SERVICE       unit name
#   API_WAIT_SECS how long to wait for the API after a restart (default 180)
#   INJECT        zip|jar (default: autodetect, zip preferred)
set -uo pipefail

MANIFEST="${MANIFEST:-$(dirname "$0")/patch-manifest.txt}"
JAR="${JAR:-/usr/share/cloudstack-management/lib/cloudstack-4.23.0.0.jar}"
BACKUP_ROOT="${BACKUP_ROOT:-/var/backups/cloudstack}"
JOB_CHECK_CMD="${JOB_CHECK_CMD:-}"
API_URL="${API_URL:-http://127.0.0.1:8080/client/api}"
SYSTEMCTL="${SYSTEMCTL:-systemctl}"
SERVICE="${SERVICE:-cloudstack-management}"
API_WAIT_SECS="${API_WAIT_SECS:-180}"
INJECT="${INJECT:-}"
MODE=""; RESTART=0; ROLLBACK_DIR=""

say()  { echo "  $*"; }
ok()   { echo "  ok   $*"; }
bad()  { echo "  FAIL $*"; }
die()  { echo; echo "RESULT: REFUSED — $*"; exit 1; }

usage() {
  cat <<'EOF'
usage: apply-package-patches.sh --check
       apply-package-patches.sh --apply [--restart]
       apply-package-patches.sh --rollback <backupdir> [--restart]

  --check                 read-only; reports state and the job preflight, changes nothing
  --apply                 patch a staged copy, verify it, back up, swap atomically
  --apply --restart       ...then restart and prove the API answers (auto-rollback on failure)
  --rollback <dir>        restore a backup whose bytes match its recorded SHA256SUM
EOF
  exit 2
}
help_text() {
  sed -n '2,/^set -uo/p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --check)    MODE=check ;;
    --apply)    MODE=apply ;;
    --restart)  RESTART=1 ;;
    --rollback) ROLLBACK_DIR="${2:-}"; MODE=rollback; shift ;;
    -h|--help)  help_text ;;
    *) echo "unknown argument: $1"; exit 2 ;;
  esac
  shift
done
[ -z "$MODE" ] && { echo "usage: $0 --check | --apply [--restart] | --rollback <dir> [--restart]"; exit 2; }
[ "$MODE" = rollback ] && [ -z "$ROLLBACK_DIR" ] && { echo "usage: $0 --rollback <backupdir>"; exit 2; }

# ------------------------------------------------------------------ G4: concurrency guard
# Exclusive lock for mutating modes, shared for --check. Locked on this script's own inode, so
# the guard travels with the script and needs no state directory of its own.
if ! command -v flock >/dev/null 2>&1; then
  if [ "$MODE" = check ]; then
    say "note: flock is unavailable; --check is read-only and needs no lock"
  else
    die "flock is unavailable — refusing to run '$MODE' without the concurrency guard"
  fi
else
  exec 9<"$0" || die "cannot open $0 to take the concurrency lock"
  if [ "$MODE" = check ]; then
    flock -n -s 9 || { echo "RESULT: REFUSED — another run holds $0 (apply in progress)"; exit 5; }
  else
    flock -n -x 9 || { echo "RESULT: REFUSED — another run holds $0"; exit 5; }
  fi
fi

# ------------------------------------------------------------------ helpers
sha_of()    { sha256sum "$1" | cut -d' ' -f1; }
entry_sha() { unzip -p "$1" "$2" 2>/dev/null | sha256sum | cut -d' ' -f1; }
entry_cnt() { unzip -l "$1" 2>/dev/null | tail -1 | awk '{print $2}'; }
jar_ok()    { unzip -tq "$1" >/dev/null 2>&1; }

# Staging lives inside the target's own directory: the final mv must be a rename(2), never a
# cross-filesystem copy. One global so the EXIT trap can always remove it.
STAGE_DIR=""
cleanup() {
  case "${STAGE_DIR:-}" in
    */.dns-patch.*) rm -rf "$STAGE_DIR" ;;
  esac
  STAGE_DIR=""
}
trap cleanup EXIT

stage_in_target_dir() {
  STAGE_DIR=$(mktemp -d "$(dirname "$JAR")/.dns-patch.XXXXXX" 2>/dev/null) || {
    STAGE_DIR=""
    return 1
  }
  [ -n "$STAGE_DIR" ] && [ -d "$STAGE_DIR" ]
}

api_probe() {
  c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$API_URL" 2>/dev/null) || c=000
  case "$c" in ''|*[!0-9]*) c=000 ;; esac
  printf '%s' "$c"
}
api_healthy() {
  case "$1" in 200|401|531) return 0 ;; *) return 1 ;; esac
}
# Sets API_CODE; returns 0 if the API answered within API_WAIT_SECS.
API_CODE=000
wait_for_api() {
  deadline=$(( $(date +%s) + API_WAIT_SECS ))
  while :; do
    API_CODE=$(api_probe)
    api_healthy "$API_CODE" && return 0
    [ "$(date +%s)" -ge "$deadline" ] && return 1
    sleep 2
  done
}

# ------------------------------------------------------------------ G5: async job preflight
# The installer intentionally has no database access. JOB_CHECK_CMD must call the CloudStack API
# (for example, a root-admin cloudmonkey wrapper) and print one integer: active user jobs.
job_gate() {
  if [ -z "$JOB_CHECK_CMD" ]; then
    say "async jobs: UNKNOWN — JOB_CHECK_CMD is not configured"
    return 2
  fi
  busy=$($JOB_CHECK_CMD 2>/dev/null | tr -d '[:space:]')
  case "$busy" in
    ''|*[!0-9]*)
      say "async jobs: UNKNOWN — JOB_CHECK_CMD did not return one integer"
      return 2 ;;
  esac
  say "user async jobs in flight: $busy"
  [ "$busy" = "0" ] && return 0
  return 1
}

# Refuse, or report in --check, from a job_gate result.
job_gate_or_refuse() {
  job_gate
  case $? in
    0) return 0 ;;
    1) die "$busy async user job(s) in flight — retry when the cloud is idle" ;;
    *) die "cannot prove the cloud is idle: the API job check failed (refusing, not assuming)" ;;
  esac
}

# ------------------------------------------------------------------ G3: verified restore
# restore_jar_from <backupdir> — restores only from a backup whose bytes match its recorded
# checksum, staged inside the target directory and renamed into place. Returns 0 on success.
restore_jar_from() {
  rdir="$1"; rjar="$rdir/cloudstack-4.23.0.0.jar"
  [ -f "$rjar" ] || { bad "no backed-up jar at $rjar"; return 1; }
  [ -f "$rdir/SHA256SUM" ] || { bad "no SHA256SUM in $rdir — an unverified backup is not a rollback source"; return 1; }
  rec=$(awk 'NR==1{print $1}' "$rdir/SHA256SUM" 2>/dev/null)
  case "$rec" in
    ''|*[!0-9a-fA-F]*) bad "SHA256SUM in $rdir is empty or malformed"; return 1 ;;
  esac
  [ ${#rec} -eq 64 ] || { bad "SHA256SUM in $rdir is not a sha256 digest"; return 1; }
  got=$(sha_of "$rjar")
  [ "$got" = "$rec" ] || { bad "backup jar does not match its recorded checksum ($got != $rec)"; return 1; }
  stage_in_target_dir || { bad "cannot create a staging directory inside $(dirname "$JAR")"; return 1; }
  cp -a "$rjar" "$STAGE_DIR/restore.jar" || { bad "staging copy of the backup failed"; return 1; }
  [ "$(sha_of "$STAGE_DIR/restore.jar")" = "$rec" ] || { bad "staged restore copy is not byte-identical"; return 1; }
  sync
  mv -f "$STAGE_DIR/restore.jar" "$JAR" || { bad "rename into $JAR failed"; return 1; }
  [ "$(sha_of "$JAR")" = "$rec" ] || { bad "restored jar does not match the recorded checksum"; return 1; }
  ok "restored $JAR from $rdir ($rec)"
  return 0
}

# ------------------------------------------------------------------ rollback mode
if [ "$MODE" = rollback ]; then
  # A directory, or a file (e.g. /var/backups/cloudstack/LATEST) containing one.
  if [ -f "$ROLLBACK_DIR" ] && [ ! -d "$ROLLBACK_DIR" ]; then
    RB=$(sed -n '1p' "$ROLLBACK_DIR" | tr -d '\r')
    say "rollback target (from $ROLLBACK_DIR): $RB"
    ROLLBACK_DIR="$RB"
  fi
  [ -d "$ROLLBACK_DIR" ] || die "rollback target is not a directory: $ROLLBACK_DIR"
  [ -d "$(dirname "$JAR")" ] || die "target directory does not exist: $(dirname "$JAR")"

  say "=== preflight ==="
  job_gate_or_refuse

  say "=== restore ==="
  if ! restore_jar_from "$ROLLBACK_DIR"; then
    echo; echo "RESULT: REFUSED — backup could not be verified; $JAR was not changed"
    exit 1
  fi

  if [ "$RESTART" = 1 ]; then
    $SYSTEMCTL restart "$SERVICE" || { echo "RESULT: FAILED — $SYSTEMCTL restart failed after restore"; exit 4; }
    say "restarted; waiting up to ${API_WAIT_SECS}s for the API"
    if ! wait_for_api; then
      echo "RESULT: FAILED — restored jar is in place but the API answered '$API_CODE' — manual attention required"
      exit 4
    fi
    ok "API answering ($API_CODE)"
  fi
  echo "RESULT: ROLLED BACK"; exit 0
fi

# ------------------------------------------------------------------ read-only gates
[ -r "$MANIFEST" ] || die "manifest not readable: $MANIFEST"
[ -r "$JAR" ]      || die "jar not readable: $JAR"

mval() { sed -n "s/^$1[[:space:]]*=[[:space:]]*//p" "$MANIFEST" | head -1; }

want_version=$(mval cloudstack.version)
jar_version=$(basename "$JAR" | sed -n 's/^cloudstack-\([0-9][0-9.]*\)\.jar\(\..*\)\{0,1\}$/\1/p')
say "jar version: ${jar_version:-unknown}   manifest expects: $want_version"
[ "$jar_version" = "$want_version" ] || die "CloudStack version mismatch — this manifest was built for $want_version"

want_entries=$(mval jar.entry_count)
have_entries=$(entry_cnt "$JAR")
say "entries: $have_entries   manifest expects: $want_entries"
[ "$have_entries" = "$want_entries" ] || die "JAR entry count differs from the manifest baseline"

# Injection tool is resolved per-method: zip is preferred, jar is an acceptable fallback.
# A read-only --check must never require either, so this is deferred to the apply path.

# Patch ids come from the manifest itself, so the count is never hard-coded.
PATCH_IDS=$(sed -n 's/^patch\.\([0-9][0-9]*\)\.name[[:space:]]*=.*/\1/p' "$MANIFEST" | sort -n)
[ -n "$PATCH_IDS" ] || die "manifest declares no patch.N.name entries"

say ""
say "manifest: $MANIFEST"
todo=(); skip=(); problems=()
for i in $PATCH_IDS; do
  name=$(mval "patch.$i.name"); entry=$(mval "patch.$i.entry")
  orig=$(mval "patch.$i.original_sha256"); new=$(mval "patch.$i.patched_sha256")
  [ -n "$name" ] || continue
  cur=$(entry_sha "$JAR" "$entry")
  prev=$(mval "patch.$i.previous_patched_sha256")
  if   [ "$cur" = "$new" ];  then skip+=("$i");   ok   "$name: already patched"
  elif [ "$cur" = "$orig" ]; then todo+=("$i");   say  "$name: unpatched, will apply"
  elif [ -n "$prev" ] && case ",$prev," in *",$cur,"*) true;; *) false;; esac; then
      todo+=("$i"); say "$name: upgrading from a previous patched build, will apply"
  else problems+=("$i"); bad "$name: UNKNOWN BYTECODE (neither baseline nor patched)"
  fi
done

if [ ${#problems[@]} -gt 0 ]; then
  say ""
  say "Refusing to touch a JAR whose classes match neither the baseline nor the patched hash."
  say "That means an upgrade, a different build, or a prior partial patch. Rebuild the manifest"
  say "against the new package — never copy old bytecode into it."
  die "${#problems[@]} unknown class(es)"
fi

if [ ${#todo[@]} -eq 0 ]; then
  echo "RESULT: NOTHING TO DO — all ${#skip[@]} classes already patched"; exit 0
fi

if [ "$MODE" = check ]; then
  say ""
  say "async job preflight (advisory; --apply refuses if this is non-zero or unknown):"
  job_gate || true
  echo; echo "RESULT: CHECK ONLY — ${#todo[@]} would be applied, 0 changes made"; exit 0
fi

# ------------------------------------------------------------------ apply: preconditions
if [ -n "$INJECT" ]; then
  case "$INJECT" in zip|jar) ;; *) die "INJECT must be zip or jar, got '$INJECT'" ;; esac
elif command -v zip >/dev/null 2>&1; then INJECT=zip
elif command -v jar >/dev/null 2>&1; then INJECT=jar
else die "neither zip nor jar is available to inject entries"
fi
say "injecting with: $INJECT"

[ -n "${BUILD_DIR:-}" ] && [ -d "$BUILD_DIR" ] \
  || die "BUILD_DIR must point at a directory holding the compiled classes (e.g. BUILD_DIR=/opt/v2build)"
say "build dir: $BUILD_DIR"

# ------------------------------------------------------------------ G1: stage inside the target dir
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
stage_in_target_dir || die "cannot create a staging directory inside $(dirname "$JAR") — needs write access to the lib directory"
STAGE="$STAGE_DIR/$(basename "$JAR")"
say "staging: $STAGE_DIR (same filesystem as $JAR, so the swap is a rename)"
cp -a "$JAR" "$STAGE" || die "staging copy failed"

INJ="$STAGE_DIR/inject"
INJECT_ENTRIES=""
for i in "${todo[@]}"; do
  name=$(mval "patch.$i.name"); entry=$(mval "patch.$i.entry")
  mkdir -p "$INJ/$(dirname "$entry")"
  src_class="$BUILD_DIR/$entry"
  [ -f "$src_class" ] || die "$name: compiled class not found at $src_class (set BUILD_DIR)"
  cp "$src_class" "$INJ/$entry"
  INJECT_ENTRIES="$INJECT_ENTRIES $entry"
done
# Inject all classes in one archive rewrite. Invoking `jar uf` once per class rewrites the 200k-entry
# CloudStack archive repeatedly and can exceed the maintenance window.
if [ "$INJECT" = zip ]; then
  ( cd "$INJ" && zip -q "$STAGE" $INJECT_ENTRIES ) || die "class injection failed"
else
  ( cd "$INJ" && jar uf "$STAGE" $INJECT_ENTRIES ) || die "class injection failed"
fi
ok "injected ${#todo[@]} class entries in one archive update"

# ------------------------------------------------------------------ verify the staged jar
say ""
say "staged verification:"
have_entries2=$(entry_cnt "$STAGE")
[ "$have_entries2" = "$want_entries" ] || die "staged JAR entry count changed ($want_entries -> $have_entries2)"
ok "entry count unchanged: $have_entries2"
jar_ok "$STAGE" || die "staged JAR fails unzip -t (corrupt archive)"
ok "unzip -t: staged archive is intact"
for i in "${todo[@]}"; do
  name=$(mval "patch.$i.name"); entry=$(mval "patch.$i.entry"); new=$(mval "patch.$i.patched_sha256")
  got=$(entry_sha "$STAGE" "$entry")
  [ "$got" = "$new" ] || die "$name: staged hash does not match the manifest"
  ok "$name: staged hash verified"
done

# ------------------------------------------------------------------ G5: nothing in flight
say ""
say "job preflight:"
job_gate_or_refuse

# ------------------------------------------------------------------ backup, then swap
say ""
say "backup:"
BAK="$BACKUP_ROOT/$STAMP"
mkdir -p "$BAK" || die "cannot create backup directory $BAK"
cp -a "$JAR" "$BAK/cloudstack-4.23.0.0.jar" || die "backup failed"
orig_hash=$(sha_of "$JAR")
bak_hash=$(sha_of "$BAK/cloudstack-4.23.0.0.jar")
[ "$orig_hash" = "$bak_hash" ] || die "backup is not byte-identical"
printf '%s  %s\n' "$bak_hash" "cloudstack-4.23.0.0.jar" > "$BAK/SHA256SUM"
# Read the record back: a rollback will trust this file, so it must be right before the swap.
[ "$(awk 'NR==1{print $1}' "$BAK/SHA256SUM")" = "$bak_hash" ] || die "recorded backup checksum does not read back"
ok "backup verified byte-identical: $BAK"

STAGED_HASH=$(sha_of "$STAGE")

sync
mv -f "$STAGE" "$JAR" || die "swap failed — live JAR unchanged, backup at $BAK"
cleanup
ok "swapped (rename within $(dirname "$JAR"))"

# Written after the rename, so its presence means the swap happened, not that it was attempted.
printf 'applied_utc=%s\npre_swap_sha256=%s\nstaged_sha256=%s\nmanifest=%s\nmanifest_sha256=%s\npatches=%s\n' \
  "$STAMP" "$orig_hash" "$STAGED_HASH" "$MANIFEST" "$(sha_of "$MANIFEST")" "$(echo $PATCH_IDS | tr ' ' ',')" \
  > "$BAK/APPLIED.txt" || say "warning: could not write $BAK/APPLIED.txt (the swap itself succeeded)"

# ------------------------------------------------------------------ G2/G6: verify, or roll back
rollback_now() {
  bad "$1"
  say "restoring the verified backup automatically: $BAK"
  if restore_jar_from "$BAK"; then
    if [ "$RESTART" = 1 ]; then
      $SYSTEMCTL restart "$SERVICE" || { echo "RESULT: FAILED — restored, but $SYSTEMCTL restart failed"; exit 4; }
      say "restarted; waiting up to ${API_WAIT_SECS}s for the API"
      if wait_for_api; then
        ok "API answering ($API_CODE) after rollback"
      else
        echo "RESULT: FAILED — rolled back on disk, API answered '$API_CODE'; manual attention required"
        exit 4
      fi
    fi
    echo
    echo "RESULT: ROLLED BACK — $1; the live JAR is the pre-change backup ($orig_hash)"
    exit 3
  fi
  echo
  echo "RESULT: FAILED — rollback could not be completed; backup at $BAK"
  echo "  manual restore: install -o root -g root -m 644 $BAK/cloudstack-4.23.0.0.jar $JAR"
  exit 4
}

say ""
say "post-swap verification:"
have_entries3=$(entry_cnt "$JAR")
[ "$have_entries3" = "$want_entries" ] || rollback_now "post-swap entry count is $have_entries3, expected $want_entries"
ok "entry count unchanged: $have_entries3"
jar_ok "$JAR" || rollback_now "post-swap unzip -t failed"
ok "unzip -t: live archive is intact"
for i in $PATCH_IDS; do
  name=$(mval "patch.$i.name"); entry=$(mval "patch.$i.entry"); new=$(mval "patch.$i.patched_sha256")
  got=$(entry_sha "$JAR" "$entry")
  [ "$got" = "$new" ] || rollback_now "$name: live hash $got does not match manifest $new"
  ok "$name: live hash verified"
done

if [ "$RESTART" = 1 ]; then
  say ""
  say "restart:"
  $SYSTEMCTL restart "$SERVICE" || rollback_now "$SYSTEMCTL restart failed"
  say "restarted; waiting up to ${API_WAIT_SECS}s for the API"
  wait_for_api || rollback_now "API did not answer within ${API_WAIT_SECS}s (last code '$API_CODE')"
  ok "API answering ($API_CODE)"
fi

echo
echo "RESULT: APPLIED ${#todo[@]} patch(es); ${#skip[@]} already present; rollback: $BAK"
echo "  rollback: sudo $0 --rollback $BAK --restart"
