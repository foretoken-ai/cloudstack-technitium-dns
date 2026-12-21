/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

/**
 * The outcome of evaluating a zone, with the evidence that produced it.
 *
 * <p>A bare status was not enough. "Two markers present, ours verifies" can mean a legitimate
 * rotation, a stale record from a failed rotation, a forged foreign marker, or a tenant
 * scribbling TXT records — and collapsing all four into {@code ROTATING} hides exactly the
 * evidence an operator needs. The status answers *may this zone be destroyed*; the counters
 * answer *what did we actually see*.
 *
 * <p>{@link #status()} is the only thing authorization may read. The counters are for
 * diagnosis, alerting and audit. They are never a substitute for the decision.
 */
public final class VerifyResult {

    private final OwnershipStatus status;
    private final int markerCount;
    private final int matchingMarkers;
    private final int foreignKidMarkers;
    private final int invalidMacMarkers;
    private final int malformedMarkers;
    private final int unknownVersionMarkers;
    private final int legacyMarkers;

    private VerifyResult(final OwnershipStatus status, final int markerCount, final int matchingMarkers,
                         final int foreignKidMarkers, final int invalidMacMarkers, final int malformedMarkers,
                         final int unknownVersionMarkers, final int legacyMarkers) {
        this.status = status;
        this.markerCount = markerCount;
        this.matchingMarkers = matchingMarkers;
        this.foreignKidMarkers = foreignKidMarkers;
        this.invalidMacMarkers = invalidMacMarkers;
        this.malformedMarkers = malformedMarkers;
        this.unknownVersionMarkers = unknownVersionMarkers;
        this.legacyMarkers = legacyMarkers;
    }

    static VerifyResult none(final OwnershipStatus status) {
        return new VerifyResult(status, 0, 0, 0, 0, 0, 0, 0);
    }

    /** @param counts index-aligned counters built by the evaluator */
    static VerifyResult of(final OwnershipStatus status, final int markerCount, final int matchingMarkers,
                           final Counts counts) {
        return new VerifyResult(status, markerCount, matchingMarkers, counts.foreignKid,
                counts.invalidMac, counts.malformed, counts.unknownVersion, counts.legacy);
    }

    /** Mutable accumulator used while walking the marker list. */
    static final class Counts {
        int foreignKid;
        int invalidMac;
        int malformed;
        int unknownVersion;
        int legacy;
    }

    /** The authorization answer. Only this field may gate a destructive operation. */
    public OwnershipStatus status() {
        return status;
    }

    /** Convenience: the same answer the manager must use. */
    public boolean allowsDestructive() {
        return status.allowsDestructive();
    }

    public int markerCount() {
        return markerCount;
    }

    /** Markers that verified under the CloudStack key. */
    public int matchingMarkers() {
        return matchingMarkers;
    }

    /** Markers carrying a different fingerprint — could be a stale key or a forgery. */
    public int foreignKidMarkers() {
        return foreignKidMarkers;
    }

    public int invalidMacMarkers() {
        return invalidMacMarkers;
    }

    public int malformedMarkers() {
        return malformedMarkers;
    }

    public int unknownVersionMarkers() {
        return unknownVersionMarkers;
    }

    public int legacyMarkers() {
        return legacyMarkers;
    }

    /** Total values present at the reserved name that were not ours. */
    public int nonMatchingMarkers() {
        return markerCount - matchingMarkers;
    }

    /**
     * Short, secret-free description of what was observed. Suitable for a log line, an audit
     * event and an API response.
     */
    public String composition() {
        if (markerCount == 0) {
            return "no markers";
        }
        final StringBuilder sb = new StringBuilder();
        sb.append(matchingMarkers).append(" matching");
        appendIf(sb, foreignKidMarkers, "foreign-kid");
        appendIf(sb, invalidMacMarkers, "invalid-mac");
        appendIf(sb, malformedMarkers, "malformed");
        appendIf(sb, unknownVersionMarkers, "unknown-version");
        appendIf(sb, legacyMarkers, "legacy-v1");
        return sb.toString();
    }

    private static void appendIf(final StringBuilder sb, final int count, final String label) {
        if (count > 0) {
            sb.append(", ").append(count).append(' ').append(label);
        }
    }

    /** Never includes a key, a MAC or a full reference. */
    @Override
    public String toString() {
        return "VerifyResult[" + status + "; " + composition() + "]";
    }
}
