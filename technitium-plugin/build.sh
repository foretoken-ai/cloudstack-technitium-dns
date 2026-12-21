#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# Build the Technitium plugin artefact. Package-owned CloudStack patches are built and
# installed separately from ../cloudstack-patches.
set -euo pipefail

cd "$(dirname "$0")"
ROOT="$PWD"
MODE="${1:-}"
[ $# -gt 0 ] && shift
REMOTE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --remote) REMOTE="${2:-}"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

BUILD="$ROOT/build"
die() { echo "RESULT: REFUSED — $*" >&2; exit 1; }
ok() { echo "  ok   $*"; }
usable_javac() { [ -n "${1:-}" ] && [ -x "$1" ] && "$1" -version >/dev/null 2>&1; }
require_java11() {
  local javac_path="$1" version
  [ -x "$javac_path" ] || die "Java 11 javac is unavailable"
  version=$("$javac_path" -version 2>&1)
  case "$version" in
    "javac 11."*) echo "  toolchain: $version" ;;
    *) die "Java 11 javac required; selected compiler is not Java 11" ;;
  esac
}

if [ -n "$REMOTE" ] && [ "$MODE" = plugin ]; then
  JAVAC=""
  JAVA=""
  JAR=""
  echo "  toolchain: remote target (checked during compilation)"
elif [ -n "${JAVA_HOME:-}" ] && usable_javac "$JAVA_HOME/bin/javac"; then
  JAVAC="$JAVA_HOME/bin/javac"; JAVA="$JAVA_HOME/bin/java"; JAR="$JAVA_HOME/bin/jar"
elif usable_javac "$(command -v javac 2>/dev/null || true)"; then
  JAVAC="$(command -v javac)"; JAVA="$(command -v java)"; JAR="$(command -v jar)"
elif [ "$(uname -s)" = Darwin ] && [ -x /usr/libexec/java_home ]; then
  JAVA_HOME=$(/usr/libexec/java_home 2>/dev/null || true)
  usable_javac "$JAVA_HOME/bin/javac" || die "no working JDK; set JAVA_HOME"
  JAVAC="$JAVA_HOME/bin/javac"; JAVA="$JAVA_HOME/bin/java"; JAR="$JAVA_HOME/bin/jar"
else
  die "no working JDK; set JAVA_HOME to a JDK 11+"
fi
[ -n "$REMOTE" ] && [ "$MODE" = plugin ] || echo "  toolchain: $($JAVAC -version 2>&1)"

case "$MODE" in
  pure)
    rm -rf "$BUILD/pure"
    mkdir -p "$BUILD/pure"
    # Paths contain no whitespace in this source tree; sort makes compilation input deterministic.
    SOURCES="$(find src/pure -name '*.java' -not -name '._*' | sort)
test/org/apache/cloudstack/dns/technitium/OwnershipTest.java"
    [ -n "$SOURCES" ] || die "no pure/test Java sources found"
    # shellcheck disable=SC2086
    "$JAVAC" --release 11 -proc:none -Xlint:all -Werror -d "$BUILD/pure" $SOURCES
    "$JAVA" -cp "$BUILD/pure" org.apache.cloudstack.dns.technitium.OwnershipTest
    echo "RESULT: PURE BUILD OK"
    ;;

  test)
    ./test/run.sh
    ./test/run-provisioning-tests.sh
    ./test/run-provider-fake.sh
    ./test/run-manager-release.sh
    ./test/test-install-plugin.sh
    echo "RESULT: TEST BUILD OK"
    ;;

  plugin)
    rm -rf "$BUILD/plugin"
    mkdir -p "$BUILD/plugin/classes"

    if [ -z "$REMOTE" ]; then
      # Exact target classpath: supplied directly (deployed jars copied off a management host) or
      # the live management-server lib directories. Never a guessed or historical classpath.
      CP="${CLOUDSTACK_TARGET_CP:-}"
      if [ -z "$CP" ]; then
        [ -d /usr/share/cloudstack-management/lib ] || die "run plugin mode on a management server, pass --remote user@host, or set CLOUDSTACK_TARGET_CP"
        CP='/usr/share/cloudstack-management/lib/*:/usr/share/cloudstack-common/lib/*'
      fi
      SOURCES=$(find src/pure src/overlay/org/apache/cloudstack/dns/technitium -name '*.java' -not -name '._*' | sort)
      # shellcheck disable=SC2086
      "$JAVAC" --release 11 -proc:none -Xlint:all -Werror -cp "$CP" -d "$BUILD/plugin/classes" $SOURCES
    else
      CP='/usr/share/cloudstack-management/lib/*:/usr/share/cloudstack-common/lib/*'
      REMOTE_JAVA_HOME="${REMOTE_JAVA_HOME:-/usr/lib/jvm/java-11-openjdk-amd64}"
      STAGE="/tmp/dns-technitium-plugin-$$"
      cleanup_remote_stage() {
        local status=$?
        if ! ssh -o BatchMode=yes "$REMOTE" "rm -rf '$STAGE' && test ! -e '$STAGE'" >/dev/null 2>&1; then
          echo "remote plugin build staging cleanup could not be verified" >&2
          status=1
        fi
        trap - EXIT
        if [ "$status" -ne 0 ]; then
          exit "$status"
        fi
      }
      trap cleanup_remote_stage EXIT
      ssh -o BatchMode=yes -o ConnectTimeout=10 "$REMOTE" "test ! -e '$STAGE' && (umask 077; mkdir -m 700 '$STAGE' && mkdir -m 700 '$STAGE/src' '$STAGE/out' '$STAGE/resources')" \
        || die "cannot prepare remote build directory"
      ssh -o BatchMode=yes "$REMOTE" "version=\$('${REMOTE_JAVA_HOME}/bin/javac' -version 2>&1); case \"\$version\" in javac\\ 11.*) echo \"  toolchain: \$version\";; *) echo \"Java 11 javac required on target\" >&2; exit 1;; esac" \
        || die "target Java 11 compiler is unavailable"
      tar czf - --exclude='._*' --exclude='.DS_Store' \
          src/pure src/overlay/org/apache/cloudstack/dns/technitium resources \
        | ssh -o BatchMode=yes "$REMOTE" "tar xzf - -C '$STAGE'" \
        || die "could not stage plugin sources"
      ssh -o BatchMode=yes "$REMOTE" "export JAVA_HOME='$REMOTE_JAVA_HOME'; export PATH=\"\$JAVA_HOME/bin:\$PATH\"; cd '$STAGE' && javac --release 11 -proc:none -Xlint:all -Werror -cp '$CP' -d out \$(find src -name '*.java' -not -name '._*' | sort) && mkdir -p out/META-INF/cloudstack/technitium && cp resources/META-INF/cloudstack/technitium/module.properties resources/META-INF/cloudstack/technitium/spring-dns-technitium-context.xml out/META-INF/cloudstack/technitium/ && jar cf cloud-plugin-dns-technitium-0.2.0.jar -C out . && unzip -tq cloud-plugin-dns-technitium-0.2.0.jar" \
        || die "remote plugin compilation or packaging failed"
      OUTPUT="$BUILD/plugin/cloud-plugin-dns-technitium-0.2.0.jar"
      scp -q "$REMOTE:$STAGE/cloud-plugin-dns-technitium-0.2.0.jar" "$OUTPUT" \
        || die "could not retrieve complete plugin JAR"
      cleanup_remote_stage
    fi

    if [ -z "$REMOTE" ]; then
      RESOURCE_DIR="${RESOURCES_DIR:-$ROOT/resources}/META-INF/cloudstack/technitium"
      [ -f "$RESOURCE_DIR/module.properties" ] || die "module.properties missing"
      [ -f "$RESOURCE_DIR/spring-dns-technitium-context.xml" ] || die "Spring context missing"
      mkdir -p "$BUILD/plugin/classes/META-INF/cloudstack/technitium"
      cp "$RESOURCE_DIR/module.properties" "$RESOURCE_DIR/spring-dns-technitium-context.xml" \
         "$BUILD/plugin/classes/META-INF/cloudstack/technitium/"
      OUTPUT="$BUILD/plugin/cloud-plugin-dns-technitium-0.2.0.jar"
      (cd "$BUILD/plugin/classes" && "$JAR" cf "$OUTPUT" .)
    fi
    unzip -tq "$OUTPUT" >/dev/null || die "plugin JAR is corrupt"

    REQUIRED='TechnitiumProvider AuthoritativeDnsVerifier OwnershipReleaseSequence ReleasePendingReference OwnershipReference OwnershipMarker OwnershipStatus ZoneIdentity ZoneOwnership VerifyResult TechnitiumOwnershipManager TechnitiumOwnershipService TechnitiumOwnershipResponse GetTechnitiumZoneOwnershipCmd ReconcileTechnitiumZoneOwnershipCmd RotateTechnitiumZoneOwnershipCmd RepairTechnitiumZoneOwnershipCmd ReleaseTechnitiumZoneOwnershipCmd'
    for class in $REQUIRED; do
      entry="org/apache/cloudstack/dns/technitium/$class.class"
      unzip -p "$OUTPUT" "$entry" >/dev/null 2>&1 || die "plugin JAR is missing $entry"
    done
    ok "complete plugin JAR: $OUTPUT"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "$OUTPUT"
    else
      shasum -a 256 "$OUTPUT"
    fi
    echo "RESULT: PLUGIN BUILD OK"
    ;;

  *)
    echo "usage: $0 pure | test | plugin [--remote user@host]" >&2
    exit 2
    ;;
esac
