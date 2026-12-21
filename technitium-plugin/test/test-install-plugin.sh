#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# Synthetic, local-only coverage for install-plugin.sh. No live JAR, API, or credential is used.
set -uo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
INSTALLER="$HERE/install-plugin.sh"
ROOT=$(mktemp -d /tmp/technitium-plugin-installer.XXXXXX) || exit 1
API_PID=""
cleanup() {
  [ -z "$API_PID" ] || kill "$API_PID" 2>/dev/null || true
  rm -rf "$ROOT"
}
trap cleanup EXIT

PASS=0
FAIL=0
report() {
  if [ "$3" = "$2" ] && [ "$4" = 0 ]; then
    PASS=$((PASS + 1)); printf '%-4s PASS %s\n' "$1" "$5"
  else
    FAIL=$((FAIL + 1)); printf '%-4s FAIL %s (rc=%s want=%s)\n' "$1" "$5" "$3" "$2"
    sed 's/^/     | /' "$ROOT/out" | tail -20
  fi
}
sha() { sha256sum "$1" | cut -d' ' -f1; }

mkdir -p "$ROOT/bin" "$ROOT/backups"
cat > "$ROOT/bin/flock" <<'EOF'
#!/bin/sh
exit 0
EOF
cat > "$ROOT/bin/chown" <<'EOF'
#!/bin/sh
exit 0
EOF
cat > "$ROOT/bin/jobs-idle" <<'EOF'
#!/bin/sh
echo 0
EOF
cat > "$ROOT/bin/jobs-busy" <<'EOF'
#!/bin/sh
echo 1
EOF
cat > "$ROOT/bin/jobs-broken" <<'EOF'
#!/bin/sh
exit 1
EOF
cat > "$ROOT/bin/systemctl" <<'EOF'
#!/bin/sh
echo "$*" >> "$SYSTEMCTL_LOG"
if [ "${SYSTEMCTL_RAISE_AT:-}" = "$(grep -c . "$SYSTEMCTL_LOG" 2>/dev/null || true)" ]; then
  python3 "$SYSTEMCTL_RAISE" "$SYSTEMCTL_PORT" >/dev/null 2>&1 &
fi
exit "${SYSTEMCTL_STATUS:-0}"
EOF
cat > "$ROOT/http401.py" <<'EOF'
import http.server, socketserver, sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(401); self.end_headers()
    def log_message(self, *_): pass
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer(("127.0.0.1", int(sys.argv[1])) , Handler).serve_forever()
EOF
chmod +x "$ROOT/bin"/*

# Select a socket once and start the common healthy API.
PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
python3 "$ROOT/http401.py" "$PORT" >/dev/null 2>&1 &
API_PID=$!
sleep 0.2
API_UP="http://127.0.0.1:$PORT/client/api"
API_DOWN="http://127.0.0.1:1/client/api"

python3 - "$ROOT/source.jar" "$ROOT/old.jar" <<'PY'
import sys, zipfile
entries = '''META-INF/cloudstack/technitium/module.properties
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
org/apache/cloudstack/dns/technitium/ReleaseTechnitiumZoneOwnershipCmd.class'''.splitlines()
for path, tag in zip(sys.argv[1:], ('new', 'old')):
    with zipfile.ZipFile(path, 'w') as z:
        for entry in entries:
            z.writestr(entry, tag + ':' + entry)
PY

sandbox() {
  CASE="$1"
  rm -rf "$ROOT/$CASE"
  mkdir -p "$ROOT/$CASE/lib" "$ROOT/$CASE/backups"
  cp "$ROOT/old.jar" "$ROOT/$CASE/lib/cloud-plugin-dns-technitium-0.2.0.jar"
  export TARGET="$ROOT/$CASE/lib/cloud-plugin-dns-technitium-0.2.0.jar"
  export BACKUP_ROOT="$ROOT/$CASE/backups"
  export SOURCE="$ROOT/source.jar"
  export JOB_CHECK_CMD="$ROOT/bin/jobs-idle"
  export SYSTEMCTL="$ROOT/bin/systemctl"
  export SYSTEMCTL_LOG="$ROOT/$CASE/systemctl.log"
  export API_URL="$API_UP"
  export API_WAIT_SECS=1
  export PATH="$ROOT/bin:$PATH"
  unset SYSTEMCTL_STATUS SYSTEMCTL_RAISE_AT SYSTEMCTL_RAISE SYSTEMCTL_PORT
}
run() { bash "$INSTALLER" "$@" >"$ROOT/out" 2>&1; return $?; }

sandbox t01
rm -f "$TARGET"
run --install; rc=$?
ok=0
[ "$(sha "$TARGET")" = "$(sha "$SOURCE")" ] || ok=1
backup=$(dirname "$(ls "$BACKUP_ROOT"/*/SHA256SUM 2>/dev/null | head -1)")
[ -n "$backup" ] && [ "$(cat "$backup/SHA256SUM")" = "ABSENT  $(basename "$TARGET")" ] && [ ! -e "$backup/$(basename "$TARGET")" ] || ok=1
report T01 0 "$rc" "$ok" 'clean install records a verified absent pre-state'

run --rollback "$backup"; rc=$?
ok=0
[ ! -e "$TARGET" ] || ok=1
report T12 0 "$rc" "$ok" 'manual rollback restores a verified absent pre-state'

sandbox t02
printf 'not an archive' > "$ROOT/bad.jar"
SOURCE="$ROOT/bad.jar" run --install; rc=$?
report T02 1 "$rc" "$( [ "$(sha "$TARGET")" = "$(sha "$ROOT/old.jar")" ] && echo 0 || echo 1 )" 'corrupt source is refused before mutation'

sandbox t03
python3 - "$ROOT/missing.jar" <<'PY'
import zipfile, sys
with zipfile.ZipFile(sys.argv[1], 'w') as z: z.writestr('x', 'x')
PY
SOURCE="$ROOT/missing.jar" run --install; rc=$?
report T03 1 "$rc" "$( [ "$(sha "$TARGET")" = "$(sha "$ROOT/old.jar")" ] && echo 0 || echo 1 )" 'source missing required class is refused'

sandbox t04
JOB_CHECK_CMD="$ROOT/bin/jobs-busy" run --install; rc=$?
report T04 1 "$rc" "$( [ "$(sha "$TARGET")" = "$(sha "$ROOT/old.jar")" ] && echo 0 || echo 1 )" 'busy API-job preflight is refused'

sandbox t05
JOB_CHECK_CMD="$ROOT/bin/jobs-broken" run --install; rc=$?
report T05 1 "$rc" "$( [ "$(sha "$TARGET")" = "$(sha "$ROOT/old.jar")" ] && echo 0 || echo 1 )" 'unknown API-job preflight is refused'

sandbox t06
cp "$ROOT/source.jar" "$TARGET"
run --install; rc=$?
report T06 0 "$rc" "$(grep -q 'NOTHING TO DO' "$ROOT/out" && echo 0 || echo 1)" 'identical complete source produces no-op'

sandbox t07
mkdir -p "$ROOT/t07/corrupt-bin"
cat > "$ROOT/t07/corrupt-bin/cp" <<'EOF'
#!/bin/sh
case "$2" in */.technitium-plugin.*) printf corrupt > "$2" ;; *) exec /bin/cp "$@" ;; esac
EOF
chmod +x "$ROOT/t07/corrupt-bin/cp"
PATH="$ROOT/t07/corrupt-bin:$PATH" run --install; rc=$?
report T07 1 "$rc" "$( [ "$(sha "$TARGET")" = "$(sha "$ROOT/old.jar")" ] && echo 0 || echo 1 )" 'staged integrity mismatch is refused before swap'

sandbox t08
# The first restart sees no API. The rollback restart launches the local 401 responder.
LATE_PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
API_URL="http://127.0.0.1:$LATE_PORT/client/api" SYSTEMCTL_RAISE_AT=2 SYSTEMCTL_RAISE="$ROOT/http401.py" SYSTEMCTL_PORT="$LATE_PORT" run --install; rc=$?
sleep 0.2
report T08 3 "$rc" "$( [ "$(sha "$TARGET")" = "$(sha "$ROOT/old.jar")" ] && grep -q 'ROLLED BACK' "$ROOT/out" && echo 0 || echo 1 )" 'health failure restores verified pre-state automatically'

sandbox t09
mkdir -p "$BACKUP_ROOT/manual"
cp "$ROOT/old.jar" "$BACKUP_ROOT/manual/$(basename "$TARGET")"
printf '%s  %s\n' "$(sha "$ROOT/old.jar")" "$(basename "$TARGET")" > "$BACKUP_ROOT/manual/SHA256SUM"
cp "$ROOT/source.jar" "$TARGET"
run --rollback "$BACKUP_ROOT/manual"; rc=$?
report T09 0 "$rc" "$( [ "$(sha "$TARGET")" = "$(sha "$ROOT/old.jar")" ] && echo 0 || echo 1 )" 'manual rollback restores a verified backup'

sandbox t10
mkdir -p "$BACKUP_ROOT/missing"
cp "$ROOT/old.jar" "$BACKUP_ROOT/missing/$(basename "$TARGET")"
run --rollback "$BACKUP_ROOT/missing"; rc=$?
report T10 1 "$rc" "$( [ "$(sha "$TARGET")" = "$(sha "$ROOT/old.jar")" ] && echo 0 || echo 1 )" 'manual rollback refuses a missing backup checksum'

sandbox t11
mkdir -p "$BACKUP_ROOT/mismatch"
cp "$ROOT/old.jar" "$BACKUP_ROOT/mismatch/$(basename "$TARGET")"
printf '%064d  %s\n' 0 "$(basename "$TARGET")" > "$BACKUP_ROOT/mismatch/SHA256SUM"
run --rollback "$BACKUP_ROOT/mismatch"; rc=$?
report T11 1 "$rc" "$( [ "$(sha "$TARGET")" = "$(sha "$ROOT/old.jar")" ] && echo 0 || echo 1 )" 'manual rollback refuses a mismatched backup checksum'

printf 'cases pass: %s fail: %s\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
echo 'RESULT: PLUGIN INSTALLER TESTS PASSED'
