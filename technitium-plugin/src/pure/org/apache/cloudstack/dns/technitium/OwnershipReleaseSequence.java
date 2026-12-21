/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

/**
 * The side-effect order for releasing a CloudStack DNS-zone association.
 *
 * <p>An imported association has no ownership proof and can only use native CloudStack unmanage.
 * An owned association first persists an identity-bound journal, then removes and verifies every
 * ownership marker, persists the post-cleanup pending state, proves absence again, and only then
 * uses native unmanage. A journal survives marker-cleanup or persistence failures; a pending state
 * survives native-unmanage failure. Neither state authorizes remote DNS deletion.
 */
public final class OwnershipReleaseSequence {

    private OwnershipReleaseSequence() {
    }

    /** The operations whose concrete implementations belong to the provider and manager. */
    public interface Actions {
        void persistJournalState() throws Exception;

        void removeAndVerifyMarkers() throws Exception;

        void persistCompletionState() throws Exception;

        void verifyMarkersAbsent() throws Exception;

        void unmanage() throws Exception;
    }

    /** Operations used only after a persisted post-cleanup state has been loaded and checked. */
    public interface PendingActions {
        void verifyMarkersAbsent() throws Exception;

        void unmanage() throws Exception;
    }

    /**
     * Run a new release exactly once. The journal write is the first side effect and must succeed
     * before any remote marker cleanup is attempted.
     */
    public static void release(final OwnershipStatus status, final Actions actions)
            throws ReleaseException {
        requireActions(actions);
        if (status == null) {
            throw refusal("null ownership status");
        }
        if (status == OwnershipStatus.IMPORTED) {
            run("native unmanage", actions::unmanage);
            return;
        }
        if (status != OwnershipStatus.VALID && status != OwnershipStatus.ROTATING) {
            throw refusal(status.name());
        }
        run("release journal persistence", actions::persistJournalState);
        run("ownership-marker removal", actions::removeAndVerifyMarkers);
        run("release completion persistence", actions::persistCompletionState);
        run("ownership-marker absence verification", actions::verifyMarkersAbsent);
        run("native unmanage", actions::unmanage);
    }

    /**
     * Resume an identity-bound pre-cleanup journal. This is the recovery path when cleanup or
     * completion persistence failed after the journal was durable. The provider may accept an
     * already-empty reserved name only for this path.
     */
    public static void resumeJournal(final Actions actions) throws ReleaseException {
        requireActions(actions);
        run("ownership-marker removal", actions::removeAndVerifyMarkers);
        run("release completion persistence", actions::persistCompletionState);
        run("ownership-marker absence verification", actions::verifyMarkersAbsent);
        run("native unmanage", actions::unmanage);
    }

    /**
     * Complete a previously persisted post-cleanup release. The markerless state is not authority
     * by itself: the manager must bind and parse the persisted reference before entering this
     * sequence, and this method still requires a fresh proof that the reserved name is empty.
     */
    public static void retryPending(final PendingActions actions) throws ReleaseException {
        if (actions == null) {
            throw refusal("pending release actions are absent");
        }
        run("ownership-marker absence verification", actions::verifyMarkersAbsent);
        run("native unmanage", actions::unmanage);
    }

    private static void requireActions(final Actions actions) throws ReleaseException {
        if (actions == null) {
            throw refusal("release actions are absent");
        }
    }

    private static ReleaseException refusal(final String status) {
        return new ReleaseException("ownership refusal: " + status, null);
    }

    private static void run(final String operation, final Step step) throws ReleaseException {
        try {
            step.run();
        } catch (Exception e) {
            throw new ReleaseException(operation, e);
        }
    }

    private interface Step {
        void run() throws Exception;
    }

    /** A fixed-message failure that never copies upstream response or credential text. */
    public static final class ReleaseException extends Exception {
        private static final long serialVersionUID = 1L;

        private ReleaseException(final String operation, final Throwable cause) {
            super(operation.startsWith("ownership refusal") ? operation
                    : "ownership release failed during " + operation, cause);
        }
    }
}
