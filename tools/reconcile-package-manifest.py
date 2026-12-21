#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns

"""Read-only reconciliation of the package patch manifest and compiled class output."""
import argparse
import hashlib
import re
import sys
from pathlib import Path

ASSIGNMENT = re.compile(r"^\s*([^#=\s]+)\s*=\s*(.*?)\s*$")
PATCH_FIELD = re.compile(r"^patch\.(\d+)\.(entry|patched_sha256)$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ReconcileError(ValueError):
    pass


def parse_manifest(path):
    """Return manifest patch entries as (id, archive-path, approved-sha256)."""
    fields = {}
    for number, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        match = ASSIGNMENT.match(raw)
        if not match:
            continue
        key, value = match.groups()
        field = PATCH_FIELD.match(key)
        if not field:
            continue
        patch_id, name = field.groups()
        slot = fields.setdefault(int(patch_id), {})
        if name in slot:
            raise ReconcileError("duplicate patch.%s.%s" % (patch_id, name))
        slot[name] = value

    if not fields:
        raise ReconcileError("manifest declares no patch entries")
    entries = []
    seen_paths = set()
    for patch_id in sorted(fields):
        slot = fields[patch_id]
        if set(slot) != {"entry", "patched_sha256"}:
            raise ReconcileError("patch.%s lacks entry or patched_sha256" % patch_id)
        entry = slot["entry"]
        digest = slot["patched_sha256"].lower()
        if not entry.endswith(".class") or entry.startswith("/") or ".." in Path(entry).parts:
            raise ReconcileError("patch.%s has unsafe class entry" % patch_id)
        if entry in seen_paths:
            raise ReconcileError("duplicate manifest class entry: %s" % entry)
        if not SHA256.fullmatch(digest):
            raise ReconcileError("patch.%s has invalid patched_sha256" % patch_id)
        seen_paths.add(entry)
        entries.append((patch_id, entry, digest))
    return entries


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def reconcile(manifest, build_dir):
    entries = parse_manifest(manifest)
    root = Path(build_dir).resolve()
    if not root.is_dir():
        raise ReconcileError("build directory is unavailable")
    actual = {item.relative_to(root).as_posix(): item
              for item in root.rglob("*.class") if item.is_file()}
    expected = {entry for _, entry, _ in entries}
    missing = sorted(expected - set(actual))
    extra = sorted(set(actual) - expected)
    if missing:
        raise ReconcileError("compiled output is missing: " + ", ".join(missing))
    if extra:
        raise ReconcileError("compiled output has unapproved entries: " + ", ".join(extra))

    result = []
    for patch_id, entry, approved in entries:
        candidate = sha256_file(actual[entry])
        if candidate != approved:
            raise ReconcileError("patch.%s candidate hash is not approved" % patch_id)
        result.append((patch_id, entry, candidate))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--build-dir", required=True)
    args = parser.parse_args(argv)
    try:
        result = reconcile(args.manifest, args.build_dir)
    except (OSError, ReconcileError) as exc:
        print("RESULT: REFUSED — %s" % exc, file=sys.stderr)
        return 1
    for patch_id, entry, digest in result:
        print("patch.%s entry=%s candidate_sha256=%s approved=yes" %
              (patch_id, entry, digest))
    print("RESULT: PACKAGE MANIFEST RECONCILED entries=%s" % len(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
