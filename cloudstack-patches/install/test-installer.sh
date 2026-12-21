#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# test-installer.sh — prove that every gate in apply-package-patches.sh fires.
#
# Runs entirely against copies under /tmp. It never touches a live management server, a live
# JAR, or a live database: the manifest, JAR, build dir, backup root, database query, service
# manager and API endpoint are all supplied through the installer's environment knobs.
#
# Usage:
#   ./test-installer.sh            # run the whole matrix
#   ./test-installer.sh T07 T14    # run named cases only
#
# Each case prints the exact installer invocation it exercises, so a test report can cite a
# command that reproduces the gate rather than a claim that it exists.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/apply-package-patches.sh"
ROOT=$(mktemp -d /tmp/dns-patch-tests.XXXXXX) || { echo "cannot create a temp dir under /tmp"; exit 1; }
trap 'rm -rf "$ROOT"' EXIT

PASS=0; FAIL=0; RAN=0
ONLY="$*"

ENTRIES='org/apache/cloudstack/dns/DnsProviderType.class
org/apache/cloudstack/dns/DnsProviderManagerImpl.class
org/apache/cloudstack/dns/DnsProviderManagerImpl$1.class
org/apache/cloudstack/dns/DnsProviderManagerImpl$2.class
org/apache/cloudstack/dns/DnsProviderManagerImpl$3.class
org/apache/cloudstack/dns/DnsProviderManagerImpl$4.class
org/apache/cloudstack/dns/DnsProviderManagerImpl$5.class
org/apache/cloudstack/dns/DnsProviderManagerImpl$6.class
org/apache/cloudstack/dns/DnsProviderManagerImpl$7.class
org/apache/cloudstack/dns/DnsProviderManagerImpl$NicLifecycleSubscriber.class
org/apache/cloudstack/dns/DnsProviderManagerImpl$VmLifecycleSubscriber.class
org/apache/cloudstack/dns/DnsProviderManagerImpl$VmRenameActionSubscriber.class
org/apache/cloudstack/api/command/user/dns/ListDnsServersCmd.class
org/apache/cloudstack/dns/DnsZone.class
org/apache/cloudstack/dns/vo/DnsZoneVO.class
org/apache/cloudstack/api/command/user/dns/UpdateDnsServerCmd.class'

say() { printf '%s\n' "$*"; }

# ------------------------------------------------------------------ fixtures
sha() { sha256sum "$1" | cut -d' ' -f1; }
mtime() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1"; }

# macOS ships a /usr/bin/jar that is a stub with no runtime behind it. Use a real JDK if present.
JARBIN=""
for c in /opt/homebrew/opt/openjdk@21/bin/jar /opt/homebrew/opt/openjdk/bin/jar /usr/bin/jar; do
  if [ -x "$c" ] && "$c" --version >/dev/null 2>&1; then JARBIN="$c"; break; fi
done
[ -n "$JARBIN" ] || { echo "no usable jar binary found (needed to build the fixture archive)"; exit 1; }

build_fixture() {
  d=$1; rm -rf "$d"; mkdir -p "$d/jarroot" "$d/build"
  n=0
  for e in $ENTRIES; do
    n=$((n + 1))
    mkdir -p "$d/jarroot/$(dirname "$e")" "$d/build/$(dirname "$e")"
    printf 'ORIGINAL-CLASS-%s\n' "$n" > "$d/jarroot/$e"
    printf 'PATCHED-CLASS-%s\n'  "$n" > "$d/build/$e"
  done
  printf 'name=technitium\n' > "$d/jarroot/module.properties"
  ( cd "$d/jarroot" && "$JARBIN" cf "$d/cloudstack-4.23.0.0.jar" \
      $(find . -type f | sed 's|^\./||' | sort) ) || { echo "fixture jar build failed"; exit 1; }

  {
    echo "# synthetic manifest — same format as install/patch-manifest.txt"
    echo "cloudstack.version      = 4.23.0.0"
    echo "jar.entry_count         = $(unzip -l "$d/cloudstack-4.23.0.0.jar" | tail -1 | awk '{print $2}')"
    n=0
    for e in $ENTRIES; do
      n=$((n + 1))
      echo ""
      echo "patch.$n.name            = $(basename "$e" .class)"
      echo "patch.$n.entry           = $e"
      echo "patch.$n.original_sha256 = $(sha "$d/jarroot/$e")"
      echo "patch.$n.patched_sha256  = $(sha "$d/build/$e")"
    done
  } > "$d/manifest.txt"
}

# Per-case sandbox: a fresh copy of the pristine jar plus its own backup root.
sandbox() {
  c=$1; rm -rf "$ROOT/$c"; mkdir -p "$ROOT/$c/backups"
  cp "$ROOT/fixture/cloudstack-4.23.0.0.jar" "$ROOT/$c/"
}

# ------------------------------------------------------------------ shims
mkdir -p "$ROOT/bin"
printf '#!/bin/sh\necho 0\n'                 > "$ROOT/bin/db_idle"
printf '#!/bin/sh\necho 2\n'                 > "$ROOT/bin/db_busy"
printf '#!/bin/sh\nexit 1\n'                 > "$ROOT/bin/db_down"
printf '#!/bin/sh\nexit 0\n'                 > "$ROOT/bin/flock_ok"
printf '#!/bin/sh\nexit 1\n'                 > "$ROOT/bin/flock_busy"
cat > "$ROOT/bin/systemctl" <<'EOF'
#!/bin/sh
echo "$@" >> "${SYSTEMCTL_LOG:-/dev/null}"
# Optional: raise a listener on the Nth restart, so a rollback can be seen to heal the service.
if [ -n "${SYSTEMCTL_RAISE_AT:-}" ]; then
  n=$(grep -c . "${SYSTEMCTL_LOG:-/dev/null}" 2>/dev/null || echo 0)
  if [ "$n" -ge "$SYSTEMCTL_RAISE_AT" ]; then
    python3 "$SYSTEMCTL_RAISE_CMD" "$SYSTEMCTL_RAISE_PORT" >/dev/null 2>&1 &
  fi
fi
[ "${SYSTEMCTL_FAIL:-0}" = 1 ] && exit 1
exit 0
EOF
# Fault injection: make `unzip -t` fail for the LIVE jar only, leaving the staged copy intact.
# This is how the post-swap verification branch is proved without corrupting a real archive.
cat > "$ROOT/bin/unzip_t_broken" <<'EOF'
#!/bin/sh
case "$*" in
  *-tq*)
    case "$*" in
      */.dns-patch.*) exec /usr/bin/unzip "$@" ;;
      *) echo "injected: test archive failure"; exit 1 ;;
    esac ;;
esac
exec /usr/bin/unzip "$@"
EOF
chmod +x "$ROOT"/bin/*
cp "$ROOT/bin/flock_ok" "$ROOT/bin/flock"    # macOS has no flock; the shim stands in
ln -sf "$JARBIN" "$ROOT/bin/jar"             # the real JDK jar, for the INJECT=jar case
ORIG_PATH="$PATH"
PATH="$ROOT/bin:$PATH"

# Minimal PATH with no zip and no jar, for the --check case.
mkdir -p "$ROOT/path-min"
for t in bash sed awk grep cut tr mktemp dirname basename date unzip sha256sum curl sort cat rm \
         mkdir cp mv sync head tail chmod sleep; do
  p=$(command -v "$t" 2>/dev/null) && ln -sf "$p" "$ROOT/path-min/$t"
done
cp "$ROOT/bin/flock_ok" "$ROOT/path-min/flock"

# A tiny API that always answers 401, as an unauthenticated management API does.
cat > "$ROOT/api.py" <<'EOF'
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(401); self.send_header('Content-Length', '0'); self.end_headers()
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
srv = socketserver.TCPServer(('127.0.0.1', 0), H)
open(sys.argv[1], 'w').write(str(srv.server_address[1]))
srv.serve_forever()
EOF
python3 "$ROOT/api.py" "$ROOT/api.port" &
API_PID=$!
trap 'kill $API_PID 2>/dev/null; rm -rf "$ROOT"' EXIT
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$ROOT/api.port" ] && break; sleep 0.3; done
API_UP="http://127.0.0.1:$(cat "$ROOT/api.port")/client/api"
API_DOWN="http://127.0.0.1:1/client/api"

cat > "$ROOT/api_fixed.py" <<'EOF'
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(401); self.send_header('Content-Length', '0'); self.end_headers()
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
EOF
# A port that is free now and stays free until a test asks for it.
LATE_PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
API_LATE="http://127.0.0.1:$LATE_PORT/client/api"

build_fixture "$ROOT/fixture"

# ------------------------------------------------------------------ case driver
want() { [ -z "$ONLY" ] && return 0; for w in $ONLY; do [ "$w" = "$1" ] && return 0; done; return 1; }

report() {   # report <id> <desc> <expected-rc> <actual-rc> <extra-ok 0/1> <extra-text>
  RAN=$((RAN + 1))
  if [ "$4" = "$3" ] && [ "$5" = 0 ]; then
    PASS=$((PASS + 1)); printf '%-4s %-52s PASS  rc=%s %s\n' "$1" "$2" "$4" "$6"
  else
    FAIL=$((FAIL + 1)); printf '%-4s %-52s FAIL  rc=%s (want %s) %s\n' "$1" "$2" "$4" "$3" "$6"
    sed 's/^/      | /' "$ROOT/out.txt" | tail -25
  fi
}

unchanged() { [ "$(sha "$ROOT/$1/cloudstack-4.23.0.0.jar")" = "$PRISTINE" ]; }

# Common environment for an apply against a sandbox copy.
base_env() {
  export MANIFEST="$ROOT/fixture/manifest.txt"
  export JAR="$ROOT/$1/cloudstack-4.23.0.0.jar"
  export BACKUP_ROOT="$ROOT/$1/backups"
  export BUILD_DIR="$ROOT/fixture/build"
  export JOB_CHECK_CMD="$ROOT/bin/db_idle"
  export SYSTEMCTL="$ROOT/bin/systemctl"
  export API_URL="$API_UP"
  export API_WAIT_SECS=4
  export SYSTEMCTL_LOG="$ROOT/$1/systemctl.log"
  unset INJECT 2>/dev/null || true
}

PRISTINE=$(sha "$ROOT/fixture/cloudstack-4.23.0.0.jar")

say "installer: $SCRIPT"
say "sandbox:   $ROOT"
say ""

# ------------------------------------------------------------------ T01 read-only check, no zip/jar
if want T01; then
  sandbox t01
  before=$(sha "$ROOT/t01/cloudstack-4.23.0.0.jar"); bmt=$(mtime "$ROOT/t01/cloudstack-4.23.0.0.jar")
  PATH="$ROOT/path-min" MANIFEST="$ROOT/fixture/manifest.txt" \
    JAR="$ROOT/t01/cloudstack-4.23.0.0.jar" JOB_CHECK_CMD="$ROOT/bin/db_idle" \
    bash "$SCRIPT" --check >"$ROOT/out.txt" 2>&1; rc=$?
  amt=$(mtime "$ROOT/t01/cloudstack-4.23.0.0.jar")
  ok=0
  [ "$(sha "$ROOT/t01/cloudstack-4.23.0.0.jar")" = "$before" ] || ok=1
  [ "$amt" = "$bmt" ] || ok=1
  grep -q "CHECK ONLY" "$ROOT/out.txt" || ok=1
  grep -q "16 would be applied" "$ROOT/out.txt" || ok=1
  report T01 "--check with no zip and no jar on PATH is read-only" 0 "$rc" "$ok" "jar bytes+mtime unchanged"
fi

# ------------------------------------------------------------------ T02 unknown bytecode
if want T02; then
  sandbox t02
  # replace one class entry with bytecode matching neither hash
  mkdir -p "$ROOT/t02/x/org/apache/cloudstack/dns"
  printf 'SOMETHING-ELSE\n' > "$ROOT/t02/x/org/apache/cloudstack/dns/DnsZone.class"
  ( cd "$ROOT/t02/x" && "$JARBIN" uf "$ROOT/t02/cloudstack-4.23.0.0.jar" org/apache/cloudstack/dns/DnsZone.class )
  base_env t02
  bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "UNKNOWN BYTECODE" "$ROOT/out.txt" || ok=1
  [ -z "$(ls -A "$ROOT/t02/backups")" ] || ok=1
  report T02 "unknown bytecode refused, no backup created" 1 "$rc" "$ok" "backups dir empty"
fi

# ------------------------------------------------------------------ T03 entry count
if want T03; then
  sandbox t03
  mkdir -p "$ROOT/t03/x/extra"; printf 'x\n' > "$ROOT/t03/x/extra/New.class"
  ( cd "$ROOT/t03/x" && "$JARBIN" uf "$ROOT/t03/cloudstack-4.23.0.0.jar" extra/New.class )
  base_env t03
  bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "entry count differs" "$ROOT/out.txt" || ok=1
  report T03 "entry-count drift refused" 1 "$rc" "$ok" ""
fi

# ------------------------------------------------------------------ T04 version mismatch
if want T04; then
  sandbox t04
  mv "$ROOT/t04/cloudstack-4.23.0.0.jar" "$ROOT/t04/cloudstack-4.22.0.0.jar"
  base_env t04
  JAR="$ROOT/t04/cloudstack-4.22.0.0.jar"
  bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "version mismatch" "$ROOT/out.txt" || ok=1
  report T04 "unknown CloudStack version refused" 1 "$rc" "$ok" ""
fi

# ------------------------------------------------------------------ T05 BUILD_DIR missing
if want T05; then
  sandbox t05
  base_env t05
  BUILD_DIR="$ROOT/does-not-exist"
  bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "BUILD_DIR must point" "$ROOT/out.txt" || ok=1
  unchanged t05 || ok=1
  [ -z "$(ls -A "$ROOT/t05/backups")" ] || ok=1
  report T05 "missing BUILD_DIR refused before any change" 1 "$rc" "$ok" ""
fi

# ------------------------------------------------------------------ T06 concurrency guard
if want T06; then
  sandbox t06
  base_env t06
  PATH="$ROOT/bin:$PATH"
  cp "$ROOT/bin/flock_busy" "$ROOT/bin/flock"
  bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "another run holds" "$ROOT/out.txt" || ok=1
  unchanged t06 || ok=1
  [ -z "$(ls -A "$ROOT/t06/backups")" ] || ok=1
  report T06 "second run refused while the lock is held" 5 "$rc" "$ok" "flock shim returns 1"
  cp "$ROOT/bin/flock_ok" "$ROOT/bin/flock"
fi

# ------------------------------------------------------------------ T07 flock absent
if want T07; then
  sandbox t07
  base_env t07
  mkdir -p "$ROOT/noflock"
  for t in bash sed awk grep cut tr mktemp dirname basename date unzip sha256sum curl sort cat rm \
           mkdir cp mv sync head tail chmod sleep; do
    p=$(command -v "$t" 2>/dev/null) && ln -sf "$p" "$ROOT/noflock/$t"
  done
  PATH="$ROOT/noflock" bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "flock is unavailable" "$ROOT/out.txt" || ok=1
  unchanged t07 || ok=1
  report T07 "missing flock is fail-closed for --apply" 1 "$rc" "$ok" ""
  PATH="$ROOT/noflock" bash "$SCRIPT" --check >"$ROOT/out2.txt" 2>&1; rc2=$?
  report T07b "--check still works without flock" 0 "$rc2" "$(grep -q 'CHECK ONLY' "$ROOT/out2.txt" && echo 0 || echo 1)" ""
fi

# ------------------------------------------------------------------ T08 jobs in flight
if want T08; then
  sandbox t08
  base_env t08
  JOB_CHECK_CMD="$ROOT/bin/db_busy"
  bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "in flight" "$ROOT/out.txt" || ok=1
  unchanged t08 || ok=1
  [ -z "$(ls -A "$ROOT/t08/backups")" ] || ok=1
  report T08 "in-flight async jobs refused" 1 "$rc" "$ok" "DB reports 2"
fi

# ------------------------------------------------------------------ T09 job query unanswerable
if want T09; then
  sandbox t09
  base_env t09
  JOB_CHECK_CMD="$ROOT/bin/db_down"
  bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "cannot prove the cloud is idle" "$ROOT/out.txt" || ok=1
  unchanged t09 || ok=1
  report T09 "unanswerable job query refused (never a pass)" 1 "$rc" "$ok" "JOB_CHECK_CMD exits 1"
fi

# ------------------------------------------------------------------ T10 happy path
if want T10; then
  sandbox t10
  base_env t10
  bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0
  grep -q "RESULT: APPLIED 16" "$ROOT/out.txt" || { ok=1; say "      dbg: result line missing"; }
  for e in $ENTRIES; do
    live=$(unzip -p "$ROOT/t10/cloudstack-4.23.0.0.jar" "$e" | sha256sum | cut -d' ' -f1)
    want_h=$(sha "$ROOT/fixture/build/$e")
    [ "$live" = "$want_h" ] || { ok=1; say "      dbg: $e live=$live want=$want_h"; }
  done
  a=$(unzip -l "$ROOT/t10/cloudstack-4.23.0.0.jar" | tail -1 | awk '{print $2}')
  b=$(unzip -l "$ROOT/fixture/cloudstack-4.23.0.0.jar" | tail -1 | awk '{print $2}')
  [ "$a" = "$b" ] || { ok=1; say "      dbg: entry count $a != $b"; }
  ls "$ROOT/t10/backups"/*/SHA256SUM >/dev/null 2>&1 || { ok=1; say "      dbg: no backup checksum"; }
  left=$(ls -A "$ROOT/t10" | grep '^\.dns-patch\.' | tr '\n' ' ')
  [ -z "$left" ] || { ok=1; say "      dbg: staging left behind: $left"; }
  report T10 "apply: sixteen classes patched, backup verified, staging removed" 0 "$rc" "$ok" ""

  bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "NOTHING TO DO" "$ROOT/out.txt" || ok=1
  report T10b "re-apply is a no-op" 0 "$rc" "$ok" ""
fi

# ------------------------------------------------------------------ T11 post-swap verification failure -> auto rollback
if want T11; then
  sandbox t11
  base_env t11
  PATH="$ROOT/bin:$PATH"
  cp "$ROOT/bin/unzip_t_broken" "$ROOT/bin/unzip"
  bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "RESULT: ROLLED BACK" "$ROOT/out.txt" || ok=1
  unchanged t11 || ok=1
  rm -f "$ROOT/bin/unzip"; ln -sf /usr/bin/unzip "$ROOT/bin/unzip"
  report T11 "post-swap unzip -t failure rolls back automatically" 3 "$rc" "$ok" "live jar == pre-change bytes"
fi

# ------------------------------------------------------------------ T12 health failure -> auto rollback
if want T12; then
  sandbox t12
  base_env t12
  # The patched jar "breaks" the server: nothing listens until the rollback restart raises it.
  API_URL="$API_LATE"
  SYSTEMCTL_RAISE_AT=2 SYSTEMCTL_RAISE_CMD="$ROOT/api_fixed.py" SYSTEMCTL_RAISE_PORT="$LATE_PORT"
  export SYSTEMCTL_RAISE_AT SYSTEMCTL_RAISE_CMD SYSTEMCTL_RAISE_PORT
  bash "$SCRIPT" --apply --restart >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "RESULT: ROLLED BACK" "$ROOT/out.txt" || ok=1
  grep -q "API answering (401) after rollback" "$ROOT/out.txt" || ok=1
  unchanged t12 || ok=1
  [ "$(grep -c restart "$ROOT/t12/systemctl.log")" -ge 2 ] || ok=1
  report T12 "dead API: restores the backup, restarts, API returns" 3 "$rc" "$ok" "two restarts, healed"
fi

# ------------------------------------------------------------------ T13 healthy restart
if want T13; then
  sandbox t13
  base_env t13
  bash "$SCRIPT" --apply --restart >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "API answering (401)" "$ROOT/out.txt" || ok=1
  grep -q "RESULT: APPLIED" "$ROOT/out.txt" || ok=1
  report T13 "apply --restart with a healthy API" 0 "$rc" "$ok" ""
fi

# ------------------------------------------------------------------ rollback cases
if want T14; then
  sandbox t14
  base_env t14
  mkdir -p "$ROOT/t14/bak"
  cp "$ROOT/fixture/cloudstack-4.23.0.0.jar" "$ROOT/t14/bak/"
  bash "$SCRIPT" --rollback "$ROOT/t14/bak" >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "no SHA256SUM" "$ROOT/out.txt" || ok=1
  unchanged t14 || ok=1
  report T14 "rollback without a recorded checksum is refused" 1 "$rc" "$ok" "jar untouched"
fi

if want T15; then
  sandbox t15
  base_env t15
  mkdir -p "$ROOT/t15/bak"
  printf 'OLD\n' > "$ROOT/t15/bak/cloudstack-4.23.0.0.jar"
  printf '%s  cloudstack-4.23.0.0.jar\n' "$(printf 'a%.0s' $(seq 1 64))" > "$ROOT/t15/bak/SHA256SUM"
  bash "$SCRIPT" --rollback "$ROOT/t15/bak" >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "does not match its recorded checksum" "$ROOT/out.txt" || ok=1
  unchanged t15 || ok=1
  report T15 "rollback from a backup that fails its checksum is refused" 1 "$rc" "$ok" ""
fi

if want T16; then
  sandbox t16
  base_env t16
  mkdir -p "$ROOT/t16/bak"
  cp "$ROOT/fixture/cloudstack-4.23.0.0.jar" "$ROOT/t16/bak/"
  printf '%s  cloudstack-4.23.0.0.jar\n' "$(sha "$ROOT/t16/bak/cloudstack-4.23.0.0.jar")" > "$ROOT/t16/bak/SHA256SUM"
  printf 'patched-in-the-meantime\n' > "$ROOT/t16/cloudstack-4.23.0.0.jar"
  bash "$SCRIPT" --rollback "$ROOT/t16/bak" >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "RESULT: ROLLED BACK" "$ROOT/out.txt" || ok=1
  unchanged t16 || ok=1
  report T16 "verified rollback restores byte-identical bytes" 0 "$rc" "$ok" ""
fi

if want T17; then
  sandbox t17
  base_env t17
  mkdir -p "$ROOT/t17/bak"
  cp "$ROOT/fixture/cloudstack-4.23.0.0.jar" "$ROOT/t17/bak/"
  printf '%s  cloudstack-4.23.0.0.jar\n' "$(sha "$ROOT/t17/bak/cloudstack-4.23.0.0.jar")" > "$ROOT/t17/bak/SHA256SUM"
  printf 'patched-in-the-meantime\n' > "$ROOT/t17/cloudstack-4.23.0.0.jar"
  API_URL="$API_DOWN"
  bash "$SCRIPT" --rollback "$ROOT/t17/bak" --restart >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "manual attention required" "$ROOT/out.txt" || ok=1
  unchanged t17 || ok=1
  report T17 "rollback whose restart does not come up exits 4" 4 "$rc" "$ok" "bytes still restored"
fi

if want T18; then
  sandbox t18
  base_env t18
  mkdir -p "$ROOT/t18/bak"
  cp "$ROOT/fixture/cloudstack-4.23.0.0.jar" "$ROOT/t18/bak/"
  printf '%s  cloudstack-4.23.0.0.jar\n' "$(sha "$ROOT/t18/bak/cloudstack-4.23.0.0.jar")" > "$ROOT/t18/bak/SHA256SUM"
  printf 'patched-in-the-meantime\n' > "$ROOT/t18/cloudstack-4.23.0.0.jar"
  echo "$ROOT/t18/bak" > "$ROOT/t18/LATEST"
  bash "$SCRIPT" --rollback "$ROOT/t18/LATEST" >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "RESULT: ROLLED BACK" "$ROOT/out.txt" || ok=1
  unchanged t18 || ok=1
  report T18 "--rollback accepts a LATEST pointer file" 0 "$rc" "$ok" ""
fi

# ------------------------------------------------------------------ T19 jar-injection fallback
if want T19; then
  sandbox t19
  base_env t19
  INJECT=jar bash "$SCRIPT" --apply >"$ROOT/out.txt" 2>&1; rc=$?
  ok=0; grep -q "injecting with: jar" "$ROOT/out.txt" || ok=1
  grep -q "RESULT: APPLIED 16" "$ROOT/out.txt" || ok=1
  report T19 "apply with jar (the tool the management host actually has)" 0 "$rc" "$ok" ""
fi

say ""
say "cases run: $RAN   pass: $PASS   fail: $FAIL"
[ "$FAIL" -eq 0 ] || exit 1
say "ALL GATES PROVED"
