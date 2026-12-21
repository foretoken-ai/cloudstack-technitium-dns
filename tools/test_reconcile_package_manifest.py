#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns

"""Self-contained tests for reconcile-package-manifest.py."""
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).with_name("reconcile-package-manifest.py")
spec = importlib.util.spec_from_file_location("reconcile", MODULE)
reconcile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reconcile)

ENTRIES = ["org/apache/cloudstack/dns/DnsProviderType.class"] + [
    "org/apache/cloudstack/dns/DnsProviderManagerImpl%s.class" % suffix
    for suffix in ("", "$1", "$2", "$3", "$4", "$5", "$6", "$7",
                   "$NicLifecycleSubscriber", "$VmLifecycleSubscriber",
                   "$VmRenameActionSubscriber")
] + [
    "org/apache/cloudstack/api/command/user/dns/ListDnsServersCmd.class",
    "org/apache/cloudstack/dns/DnsZone.class",
    "org/apache/cloudstack/dns/vo/DnsZoneVO.class",
    "org/apache/cloudstack/api/command/user/dns/UpdateDnsServerCmd.class",
]


class ReconcileTests(unittest.TestCase):
    def fixture(self):
        temp = tempfile.TemporaryDirectory()
        root = Path(temp.name)
        build = root / "classes"
        records = []
        for number, entry in enumerate(ENTRIES, 1):
            target = build / entry
            target.parent.mkdir(parents=True, exist_ok=True)
            payload = ("class-%s" % number).encode()
            target.write_bytes(payload)
            records.append((entry, hashlib.sha256(payload).hexdigest()))
        manifest = root / "manifest.txt"
        manifest.write_text("\n".join(
            "patch.%s.entry = %s\npatch.%s.patched_sha256 = %s" %
            (number, entry, number, digest)
            for number, (entry, digest) in enumerate(records, 1)
        ))
        return temp, manifest, build

    def test_exact_sixteen_entries_are_approved(self):
        temp, manifest, build = self.fixture()
        self.addCleanup(temp.cleanup)
        result = reconcile.reconcile(manifest, build)
        self.assertEqual(16, len(result))

    def test_missing_class_is_refused(self):
        temp, manifest, build = self.fixture()
        self.addCleanup(temp.cleanup)
        (build / ENTRIES[0]).unlink()
        with self.assertRaisesRegex(reconcile.ReconcileError, "missing"):
            reconcile.reconcile(manifest, build)

    def test_extra_class_is_refused(self):
        temp, manifest, build = self.fixture()
        self.addCleanup(temp.cleanup)
        extra = build / "org/apache/cloudstack/dns/Unexpected.class"
        extra.write_bytes(b"unexpected")
        with self.assertRaisesRegex(reconcile.ReconcileError, "unapproved"):
            reconcile.reconcile(manifest, build)

    def test_hash_mismatch_is_refused(self):
        temp, manifest, build = self.fixture()
        self.addCleanup(temp.cleanup)
        (build / ENTRIES[0]).write_bytes(b"changed")
        with self.assertRaisesRegex(reconcile.ReconcileError, "not approved"):
            reconcile.reconcile(manifest, build)

    def test_duplicate_manifest_entry_is_refused(self):
        temp, manifest, build = self.fixture()
        self.addCleanup(temp.cleanup)
        manifest.write_text(manifest.read_text() + "\npatch.17.entry = %s\n"
                            "patch.17.patched_sha256 = %s\n" %
                            (ENTRIES[0], "0" * 64))
        with self.assertRaisesRegex(reconcile.ReconcileError, "duplicate manifest"):
            reconcile.reconcile(manifest, build)


if __name__ == "__main__":
    unittest.main(verbosity=2)
