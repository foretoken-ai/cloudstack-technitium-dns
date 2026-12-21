/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * An identity-bound, durable state for an owned-zone release.
 *
 * <p>The pre-cleanup journal is written before the first remote marker delete. The post-cleanup
 * pending state is written only after exact marker cleanup and absence proof. The existing pending
 * encoding remains the post-cleanup format so rows written by the previous release slice remain
 * retryable. Neither state grants ordinary provider destruction authority; only the root-admin
 * manager may consume it after binding it to the current row identity.
 */
public final class ReleasePendingReference {

    /** Existing completion encoding. It is retained as the post-cleanup pending format. */
    public static final String PREFIX = "technitium-release-pending:v2:";

    /** New strict pre-cleanup journal encoding. */
    public static final String JOURNAL_PREFIX = "technitium-release-journal:v2:";

    public enum Phase {
        PRE_CLEANUP,
        POST_CLEANUP
    }

    private final Phase phase;
    private final OwnershipStatus sourceStatus;
    private final String identityFingerprint;
    private final OwnershipReference ownershipReference;

    private ReleasePendingReference(final Phase phase,
                                    final OwnershipStatus sourceStatus,
                                    final String identityFingerprint,
                                    final OwnershipReference ownershipReference) {
        this.phase = phase;
        this.sourceStatus = sourceStatus;
        this.identityFingerprint = identityFingerprint;
        this.ownershipReference = ownershipReference;
    }

    /** Create the identity-bound journal that must precede remote marker cleanup. */
    public static ReleasePendingReference createJournal(final OwnershipStatus sourceStatus,
                                                        final ZoneIdentity identity,
                                                        final String encodedReference) {
        return create(Phase.PRE_CLEANUP, sourceStatus, identity, encodedReference);
    }

    /** Create the post-cleanup pending state that permits only native-unmanage retry. */
    public static ReleasePendingReference createPending(final OwnershipStatus sourceStatus,
                                                        final ZoneIdentity identity,
                                                        final String encodedReference) {
        return create(Phase.POST_CLEANUP, sourceStatus, identity, encodedReference);
    }

    /**
     * Compatibility factory retained for callers from the original release slice. The old
     * encoding represented a post-cleanup pending state, never a pre-cleanup journal.
     */
    public static ReleasePendingReference create(final OwnershipStatus sourceStatus,
                                                 final ZoneIdentity identity,
                                                 final String encodedReference) {
        return createPending(sourceStatus, identity, encodedReference);
    }

    private static ReleasePendingReference create(final Phase phase,
                                                  final OwnershipStatus sourceStatus,
                                                  final ZoneIdentity identity,
                                                  final String encodedReference) {
        requireAuthorizedSource(sourceStatus);
        if (identity == null) {
            throw new IllegalArgumentException("zone identity is absent");
        }
        final OwnershipReference reference = parseReference(encodedReference);
        final ReleasePendingReference result = new ReleasePendingReference(phase, sourceStatus,
                fingerprint(identity), reference);
        if (result.encode().length() > 255) {
            throw new IllegalArgumentException("release state exceeds external-reference capacity");
        }
        return result;
    }

    /** True for either the current journal or the retained pending encoding. */
    public static boolean isEncodedState(final String encoded) {
        return encoded != null && (encoded.startsWith(PREFIX) || encoded.startsWith(JOURNAL_PREFIX));
    }

    /**
     * Parse the strict journal or pending format. The old three-field pending form is deliberately
     * accepted and classified as {@link Phase#POST_CLEANUP}.
     */
    public static ReleasePendingReference parse(final String encoded) {
        if (!isEncodedState(encoded)) {
            throw new IllegalArgumentException("release state is absent or unsupported");
        }
        final Phase phase = encoded.startsWith(JOURNAL_PREFIX)
                ? Phase.PRE_CLEANUP : Phase.POST_CLEANUP;
        final String prefix = phase == Phase.PRE_CLEANUP ? JOURNAL_PREFIX : PREFIX;
        final String[] fields = encoded.substring(prefix.length()).split(":", -1);
        if (fields.length != 3 || fields[0].isEmpty() || fields[1].isEmpty() || fields[2].isEmpty()) {
            throw new IllegalArgumentException("release state has the wrong field count");
        }
        final OwnershipStatus status;
        try {
            status = OwnershipStatus.valueOf(fields[0]);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("release state has an invalid source status");
        }
        requireAuthorizedSource(status);
        final String identityFingerprint = parseFingerprint(fields[1]);
        final String referenceText = decode(fields[2], "ownership reference");
        final OwnershipReference reference = parseReference(referenceText);
        final ReleasePendingReference result = new ReleasePendingReference(phase, status,
                identityFingerprint, reference);
        if (!result.encode().equals(encoded)) {
            throw new IllegalArgumentException("release state is not canonical");
        }
        return result;
    }

    public Phase phase() {
        return phase;
    }

    public boolean isPreCleanupJournal() {
        return phase == Phase.PRE_CLEANUP;
    }

    public boolean isPostCleanupPending() {
        return phase == Phase.POST_CLEANUP;
    }

    public OwnershipStatus sourceStatus() {
        return sourceStatus;
    }

    /** Internal access for the manager/provider after the state has been identity-checked. */
    OwnershipReference ownershipReference() {
        return ownershipReference;
    }

    /** True only when every identity input used by the original marker is unchanged. */
    public boolean matches(final ZoneIdentity identity) {
        return identity != null && fingerprint(identity).equals(identityFingerprint);
    }

    /** True only when this state names the exact originally authorized v2 reference. */
    public boolean matchesReference(final String encodedReference) {
        return encodedReference != null && ownershipReference.encode().equals(encodedReference);
    }

    /**
     * Match the row reference at either point in the journal lifecycle. Before persistence the
     * row still carries the original ownership reference; after the journal write it carries the
     * canonical pre-cleanup journal itself.
     */
    public boolean matchesPersistedReference(final String encodedReference) {
        return encodedReference != null
                && (encode().equals(encodedReference) || matchesReference(encodedReference));
    }

    /** Convert a pre-cleanup journal to the post-cleanup pending format. */
    public ReleasePendingReference asPostCleanupPending() {
        return new ReleasePendingReference(Phase.POST_CLEANUP, sourceStatus,
                identityFingerprint, ownershipReference);
    }

    /** Canonical persisted form. */
    public String encode() {
        final String prefix = phase == Phase.PRE_CLEANUP ? JOURNAL_PREFIX : PREFIX;
        return prefix + sourceStatus.name() + ":" + identityFingerprint + ":"
                + Base64.getUrlEncoder().withoutPadding().encodeToString(
                        ownershipReference.encode().getBytes(StandardCharsets.UTF_8));
    }

    /** Never includes the ownership key or encoded reference. */
    @Override
    public String toString() {
        return "ReleasePendingReference[" + phase + "; " + sourceStatus
                + "; identity=" + identityFingerprint + "]";
    }

    private static void requireAuthorizedSource(final OwnershipStatus status) {
        if (status != OwnershipStatus.VALID && status != OwnershipStatus.ROTATING) {
            throw new IllegalArgumentException("release state requires verified ownership");
        }
    }

    private static OwnershipReference parseReference(final String encodedReference) {
        try {
            final OwnershipReference reference = OwnershipReference.parse(encodedReference);
            if (!reference.encode().equals(encodedReference)) {
                throw new IllegalArgumentException("ownership reference is not canonical");
            }
            return reference;
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("release state has an invalid ownership reference");
        }
    }

    private static String parseFingerprint(final String encoded) {
        if (encoded.length() != 43) {
            throw new IllegalArgumentException("release state has an invalid identity fingerprint");
        }
        final byte[] fingerprint;
        try {
            fingerprint = Base64.getUrlDecoder().decode(encoded);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("release state has an invalid identity fingerprint");
        }
        if (fingerprint.length != 32
                || !Base64.getUrlEncoder().withoutPadding().encodeToString(fingerprint).equals(encoded)) {
            throw new IllegalArgumentException("release state has an invalid identity fingerprint");
        }
        return encoded;
    }

    private static String decode(final String value, final String what) {
        try {
            final byte[] decoded = Base64.getUrlDecoder().decode(value);
            final String result = new String(decoded, StandardCharsets.UTF_8);
            final String canonical = Base64.getUrlEncoder().withoutPadding().encodeToString(decoded);
            if (!canonical.equals(value)) {
                throw new IllegalArgumentException(what + " is not canonical");
            }
            return result;
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("release state has an invalid " + what);
        }
    }

    private static String fingerprint(final ZoneIdentity identity) {
        try {
            final byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(ZoneOwnership.canonicalPayload(identity).getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
