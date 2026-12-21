/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import com.cloud.user.Account;

/**
 * Exact-target manager-boundary fault-injection tests. These tests invoke the real
 * {@link TechnitiumOwnershipManager#releaseOwnership(Long, String)} method. The injected seams
 * model only the DAO read/write, provider marker transport, and native CloudStack unmanage
 * boundaries, so no management server or endpoint is contacted.
 *
 * <p>The runner compiles the real manager against the exact CloudStack 4.23 classpath before
 * executing this body. This is intentionally different from a fake manager that copies the
 * release state machine.
 */
public final class TechnitiumOwnershipManagerReleaseTest {

    private static final ZoneIdentity IDENTITY = new ZoneIdentity(
            "00000000-0000-4000-8000-000000000001", 42L, "tenant.example.internal", "Public", "PRIMARY");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Account ROOT = rootAccount();
    private static int passed;
    private static int failed;

    private TechnitiumOwnershipManagerReleaseTest() { }

    public static void main(final String[] args) throws Exception {
        rootAuthorizationIsRequiredBeforeBoundaryAccess();
        daoJournalFailureDoesNotTouchDns();
        completionReadbackFailureResumesFromJournal();
        markerCleanupFailureResumesOnlyAfterDamageIsGone();
        partialMarkerDeleteFailsClosedAndRequiresRepair();
        nativeUnmanageFailureRetriesIdempotently();
        importedReleaseIsRowOnly();
        genericMarkerlessReleaseRefuses();
        System.out.println("manager release passed: " + passed + " failed: " + failed);
        if (failed != 0) {
            System.exit(1);
        }
    }

    private static void rootAuthorizationIsRequiredBeforeBoundaryAccess() throws Exception {
        final FakeBoundary boundary = ownedBoundary();
        final TechnitiumOwnershipManager manager = manager(boundary, false);
        expectFailure("non-root release", () -> manager.releaseOwnership(7L, IDENTITY.zoneName()));
        check("MR-00", "non-root authorization blocks the real manager before DAO/provider access",
                boundary.events.isEmpty() && !boundary.loaded);
    }

    private static void daoJournalFailureDoesNotTouchDns() throws Exception {
        final FakeBoundary boundary = ownedBoundary();
        boundary.failJournalUpdate = true;
        expectFailure("journal DAO update failure", boundary::releaseNew);
        check("MR-01", "journal failure performs no marker cleanup", boundary.events.isEmpty());
        check("MR-01", "journal failure performs no native unmanage", !boundary.nativeUnmanageCalled);
    }

    private static void completionReadbackFailureResumesFromJournal() throws Exception {
        final FakeBoundary boundary = ownedBoundary();
        boundary.failCompletionReadback = true;
        expectFailure("completion read-back failure", boundary::releaseNew);
        check("MR-02", "completion failure leaves the pre-cleanup journal", boundary.isJournal());
        boundary.failCompletionReadback = false;
        boundary.retryPersisted();
        check("MR-02", "journal recovery removes markers then unmanages",
                boundary.events.equals(Arrays.asList("journal", "marker-delete", "completion", "completion",
                        "absence", "native-unmanage")));
        check("MR-02", "journal recovery leaves no marker values", boundary.markerValues.isEmpty());
    }

    private static void markerCleanupFailureResumesOnlyAfterDamageIsGone() throws Exception {
        final FakeBoundary boundary = ownedBoundary();
        boundary.failMarkerDelete = true;
        expectFailure("marker cleanup failure", boundary::releaseNew);
        check("MR-03", "marker failure retains the journal", boundary.isJournal());
        check("MR-03", "marker failure does not unmanage", !boundary.nativeUnmanageCalled);
        boundary.failMarkerDelete = false;
        boundary.retryPersisted();
        check("MR-03", "marker retry is exact and ordered", boundary.events.equals(Arrays.asList(
                "journal", "marker-delete", "completion", "absence", "native-unmanage")));
    }

    private static void partialMarkerDeleteFailsClosedAndRequiresRepair() throws Exception {
        final FakeBoundary boundary = ownedBoundary();
        boundary.markerValues.add(ZoneOwnership.marker(ZoneOwnership.newReference(RANDOM), IDENTITY).encode());
        boundary.failAfterFirstMarkerDelete = true;
        expectFailure("marker cleanup failure after first exact delete", boundary::releaseNew);
        check("MR-03", "partial cleanup retains the identity-bound journal", boundary.isJournal());
        check("MR-03", "partial cleanup leaves only the unremoved exact value", boundary.markerValues.size() == 1);
        boundary.failAfterFirstMarkerDelete = false;
        expectFailure("foreign-only residual is not retry authority", boundary::retryPersisted);
        check("MR-03", "foreign-only residual performs no further deletion or unmanage",
                boundary.count("marker-delete") == 1 && !boundary.nativeUnmanageCalled);
    }

    private static void nativeUnmanageFailureRetriesIdempotently() throws Exception {
        final FakeBoundary boundary = ownedBoundary();
        boundary.failNativeUnmanage = true;
        expectFailure("native unmanage failure", boundary::releaseNew);
        check("MR-04", "native failure leaves post-cleanup pending state", boundary.isPending());
        boundary.failNativeUnmanage = false;
        boundary.retryPersisted();
        boundary.retryPersisted();
        check("MR-04", "pending retry performs no remote marker deletion",
                boundary.count("marker-delete") == 1);
        check("MR-04", "pending retries are idempotent at native boundary",
                boundary.count("native-unmanage") == 3);
    }

    private static void importedReleaseIsRowOnly() throws Exception {
        final FakeBoundary boundary = new FakeBoundary(null, null);
        boundary.releaseNew();
        check("MR-05", "imported release performs native row-only unmanage",
                boundary.events.equals(Collections.singletonList("native-unmanage")));
        check("MR-05", "imported release never deletes remote markers", boundary.count("marker-delete") == 0);
    }

    private static void genericMarkerlessReleaseRefuses() throws Exception {
        final FakeBoundary boundary = ownedBoundary();
        boundary.markerValues.clear();
        expectFailure("generic markerless release", boundary::releaseNew);
        check("MR-06", "markerless owned row performs no marker delete", boundary.count("marker-delete") == 0);
        check("MR-06", "markerless owned row performs no native unmanage", !boundary.nativeUnmanageCalled);
    }

    private static TechnitiumOwnershipManager manager(final FakeBoundary boundary, final boolean root) {
        return new TechnitiumOwnershipManager(boundary, operation -> {
            if (!root) {
                throw new SecurityException("root administrator required");
            }
            return ROOT;
        });
    }

    private static FakeBoundary ownedBoundary() {
        final OwnershipReference reference = ZoneOwnership.newReference(RANDOM);
        final String marker = ZoneOwnership.marker(reference, IDENTITY).encode();
        return new FakeBoundary(reference, marker);
    }

    private static Account rootAccount() {
        return (Account) java.lang.reflect.Proxy.newProxyInstance(
                Account.class.getClassLoader(), new Class<?>[] { Account.class },
                (proxy, method, args) -> {
                    if ("getId".equals(method.getName())) {
                        return 1L;
                    }
                    if (method.getReturnType() == boolean.class) {
                        return false;
                    }
                    if (method.getReturnType() == long.class || method.getReturnType() == int.class) {
                        return 0;
                    }
                    return null;
                });
    }

    private static void expectFailure(final String label, final ThrowingAction action) throws Exception {
        boolean failedAsExpected = false;
        try {
            action.run();
        } catch (Exception e) {
            failedAsExpected = true;
        }
        check("MR", label + " refuses", failedAsExpected);
    }

    private static void check(final String id, final String description, final boolean condition) {
        if (condition) {
            passed++;
            System.out.println("  ok   " + id + "  " + description);
        } else {
            failed++;
            System.out.println("  FAIL " + id + "  " + description);
        }
    }

    private interface ThrowingAction {
        void run() throws Exception;
    }

    /** DAO/provider/native-unmanage seams consumed by the real manager method. */
    private static final class FakeBoundary implements TechnitiumOwnershipManager.ReleaseBoundary {
        private final OwnershipReference reference;
        private final List<String> markerValues = new ArrayList<>();
        private final List<String> events = new ArrayList<>();
        private final TechnitiumOwnershipManager.ReleaseRecord record;
        private boolean rowPresent = true;
        private boolean loaded;
        private boolean failJournalUpdate;
        private boolean failCompletionReadback;
        private boolean failMarkerDelete;
        private boolean failAfterFirstMarkerDelete;
        private boolean failNativeUnmanage;
        private boolean nativeUnmanageCalled;

        FakeBoundary(final OwnershipReference reference, final String marker) {
            this.reference = reference;
            if (marker != null) {
                markerValues.add(marker);
            }
            record = new TechnitiumOwnershipManager.ReleaseRecord(7L, IDENTITY.zoneName(), IDENTITY,
                    reference == null ? null : reference.encode());
        }

        void releaseNew() {
            manager(true).releaseOwnership(7L, IDENTITY.zoneName());
        }

        void retryPersisted() {
            manager(true).releaseOwnership(7L, IDENTITY.zoneName());
        }

        private TechnitiumOwnershipManager manager(final boolean root) {
            return new TechnitiumOwnershipManager(this, operation -> {
                if (!root) {
                    throw new SecurityException("root administrator required");
                }
                return ROOT;
            });
        }

        @Override
        public boolean acquireLock(final Long zoneId) {
            return true;
        }

        @Override
        public void releaseLock(final Long zoneId) {
        }

        @Override
        public TechnitiumOwnershipManager.ReleaseRecord load(final Long zoneId) {
            loaded = true;
            return record;
        }

        @Override
        public VerifyResult inspect(final TechnitiumOwnershipManager.ReleaseRecord value) {
            return ZoneOwnership.evaluate(value.externalReference(), markerValues, IDENTITY);
        }

        @Override
        public void persist(final TechnitiumOwnershipManager.ReleaseRecord value,
                            final ReleasePendingReference state) throws Exception {
            events.add(state.isPreCleanupJournal() ? "journal" : "completion");
            if (state.isPreCleanupJournal() && failJournalUpdate) {
                events.remove(events.size() - 1);
                throw new Exception("DAO update failure");
            }
            if (state.isPostCleanupPending() && failCompletionReadback) {
                throw new Exception("DAO completion read-back failure");
            }
            value.setExternalReference(state.encode());
        }

        @Override
        public void removeAndVerifyMarkers(final TechnitiumOwnershipManager.ReleaseRecord value,
                                           final ReleasePendingReference state) throws Exception {
            final List<String> values = new ArrayList<>(markerValues);
            if (values.isEmpty()) {
                return;
            }
            final VerifyResult result = ZoneOwnership.evaluate(state.ownershipReference().encode(), values, IDENTITY);
            if (!result.allowsDestructive()) {
                throw new Exception("damaged or foreign-only marker set refusal");
            }
            for (String marker : values) {
                if (failMarkerDelete) {
                    // A refused delete is not a completed step: record only deletes that actually
                    // removed a value, so the event log proves ordering, not attempts.
                    throw new Exception("marker delete failure");
                }
                markerValues.remove(marker);
                events.add("marker-delete");
                if (failAfterFirstMarkerDelete) {
                    throw new Exception("marker delete failure after first exact delete");
                }
            }
            if (!markerValues.isEmpty()) {
                throw new Exception("marker absence was not proved");
            }
        }

        @Override
        public void verifyMarkersAbsent(final TechnitiumOwnershipManager.ReleaseRecord value) throws Exception {
            if (!markerValues.isEmpty()) {
                throw new Exception("marker absence was not proved");
            }
            events.add("absence");
        }

        @Override
        public void unmanage(final TechnitiumOwnershipManager.ReleaseRecord value) throws Exception {
            nativeUnmanageCalled = true;
            events.add("native-unmanage");
            if (failNativeUnmanage) {
                throw new Exception("native unmanage failure");
            }
            rowPresent = false;
        }

        @Override
        public boolean rowStillPresent(final TechnitiumOwnershipManager.ReleaseRecord value) {
            return rowPresent;
        }

        boolean isJournal() {
            return record.externalReference() != null
                    && ReleasePendingReference.parse(record.externalReference()).isPreCleanupJournal();
        }

        boolean isPending() {
            return record.externalReference() != null
                    && ReleasePendingReference.parse(record.externalReference()).isPostCleanupPending();
        }

        int count(final String event) {
            int result = 0;
            for (String value : events) {
                if (event.equals(value)) {
                    result++;
                }
            }
            return result;
        }
    }
}
