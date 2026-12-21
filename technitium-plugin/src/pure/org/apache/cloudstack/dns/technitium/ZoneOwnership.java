/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure ownership cryptography: key generation, canonical payload, HMAC and evaluation.
 *
 * <p><b>No CloudStack dependency of any kind</b> — no DAO, no manager, no {@code DnsZone}, no
 * logging framework. That is testable: this module compiles and runs against nothing but the
 * JDK. If an {@code org.apache.cloudstack.dns} type or a {@code com.cloud.*} import ever
 * appears here, the design has leaked.
 *
 * <h2>The canonical payload</h2>
 * <pre>
 * cloudstack-technitium-zone-owner|v2|s=&lt;server&gt;|a=&lt;account&gt;|z=&lt;zone&gt;|ct=&lt;TYPE&gt;|pk=&lt;KIND&gt;
 * </pre>
 *
 * <p>The leading {@code cloudstack-technitium-zone-owner} token is a protocol domain
 * separator, not decoration. Every key in this design is currently used for exactly one
 * operation, so the immediate exposure is nil — but separation costs one constant and removes
 * an entire class of future bug where a key gains a second message shape and a signature from
 * one protocol verifies in another.
 *
 * <p>Every component is validated to exclude {@code |}, {@code ;} and {@code =} before
 * concatenation, so field injection is impossible by construction rather than by escaping.
 */
public final class ZoneOwnership {

    /** Protocol domain separator. Changing it invalidates every marker — it is a format break. */
    public static final String DOMAIN_SEPARATOR = "cloudstack-technitium-zone-owner";

    private static final String PAYLOAD_VERSION = "v2";

    private static final String HMAC_ALGORITHM = "HmacSHA256";

    private static final char FIELD_SEPARATOR = '|';

    private static final Pattern LABEL = Pattern.compile("^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$");

    /** How many markers may legitimately exist at the reserved name during a rotation. */
    public static final int MAX_MARKERS_PER_ZONE = 4;

    private ZoneOwnership() {
    }

    // ---------------------------------------------------------------- keys

    /** A fresh 256-bit key from the platform CSPRNG. Never derived from anything. */
    public static byte[] newKey(final SecureRandom random) {
        if (random == null) {
            throw new IllegalArgumentException("SecureRandom is required");
        }
        final byte[] key = new byte[OwnershipReference.KEY_BYTES];
        random.nextBytes(key);
        return key;
    }

    /** A fresh key and its reference in one step. */
    public static OwnershipReference newReference(final SecureRandom random) {
        return OwnershipReference.fromKey(newKey(random));
    }

    // ---------------------------------------------------------------- payload

    /** Canonical, unambiguous, domain-separated payload for the HMAC. */
    public static String canonicalPayload(final ZoneIdentity identity) {
        if (identity == null) {
            throw new IllegalArgumentException("zone identity is absent");
        }
        return DOMAIN_SEPARATOR
                + FIELD_SEPARATOR + PAYLOAD_VERSION
                + FIELD_SEPARATOR + "s=" + identity.serverUuid()
                + FIELD_SEPARATOR + "a=" + identity.accountId()
                + FIELD_SEPARATOR + "z=" + identity.zoneName()
                + FIELD_SEPARATOR + "ct=" + identity.cloudstackZoneType()
                + FIELD_SEPARATOR + "pk=" + identity.providerZoneKind();
    }

    /** Lowercase, no trailing dot, LDH labels, ≤253 characters. */
    public static String canonicalZone(final String zoneName) {
        if (zoneName == null) {
            throw new IllegalArgumentException("zone name is absent");
        }
        String zone = zoneName.trim().toLowerCase(Locale.ROOT);
        while (zone.endsWith(".")) {
            zone = zone.substring(0, zone.length() - 1);
        }
        if (zone.isEmpty()) {
            throw new IllegalArgumentException("zone name is empty");
        }
        if (zone.length() > 253) {
            throw new IllegalArgumentException("zone name exceeds 253 characters");
        }
        for (final String label : zone.split("\\.", -1)) {
            if (label.isEmpty() || label.length() > 63 || !LABEL.matcher(label).matches()) {
                throw new IllegalArgumentException("zone name contains an invalid label: '" + label + "'");
            }
        }
        rejectSeparators(zone, "zone name");
        return zone;
    }

    // ---------------------------------------------------------------- mac

    /** HMAC-SHA256 over the canonical payload. */
    public static byte[] mac(final byte[] key, final String payload) {
        try {
            final Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(key, HMAC_ALGORITHM));
            return mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
        } catch (final java.security.GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }

    /** The marker that should be present for this zone. */
    public static OwnershipMarker marker(final OwnershipReference reference, final ZoneIdentity identity) {
        final byte[] mac = mac(reference.key(), canonicalPayload(identity));
        return OwnershipMarker.of(reference.kid(), mac);
    }

    // ---------------------------------------------------------------- evaluate

    /**
     * The single entry point the provider and manager must use.
     *
     * <p>A {@code null} or blank external reference means the zone was registered as external
     * ({@link OwnershipStatus#IMPORTED}) — a first-class outcome, not a missing marker. That
     * distinction is the difference between "never ours" and "ours but damaged", and the two
     * have different recovery paths.
     *
     * <p>A canonical {@link ReleasePendingReference} is reported as {@link OwnershipStatus#RELEASE_PENDING}.
     * That state is observable but does not authorize ordinary provider destruction; only the
     * root-admin manager retry path may use it after a fresh reserved-name absence proof.
     *
     * @param externalReference the persisted reference, or {@code null}
     * @param markerValues      every TXT value at the reserved name, or {@code null}
     * @param identity          the CloudStack-side identity the marker must match
     */
    public static VerifyResult evaluate(final String externalReference, final List<String> markerValues,
                                        final ZoneIdentity identity) {
        if (identity == null) {
            throw new IllegalArgumentException("zone identity is absent");
        }
        if (externalReference == null || externalReference.trim().isEmpty()) {
            return VerifyResult.none(OwnershipStatus.IMPORTED);
        }
        if (ReleasePendingReference.isEncodedState(externalReference)) {
            try {
                ReleasePendingReference.parse(externalReference);
                return VerifyResult.none(OwnershipStatus.RELEASE_PENDING);
            } catch (IllegalArgumentException e) {
                // A damaged release journal is not retry authority. Keep the refusal explicit
                // rather than allowing its text to be interpreted as a legacy reference.
                return VerifyResult.none(OwnershipStatus.MALFORMED);
            }
        }
        final OwnershipReference reference;
        try {
            reference = OwnershipReference.parse(externalReference);
        } catch (final IllegalArgumentException e) {
            // NOT corruption — this is the normal shape of a v1 zone. The old provider wrote the
            // zone NAME into external_reference, which is not an ownership reference at all.
            // Classifying that as corruption would make every pre-v2 zone undeletable the moment a
            // v2 provider loads: a security fix that causes a lockout.
            return classifyWithoutReference(markerValues);
        }
        if (markerValues == null || markerValues.isEmpty()) {
            return VerifyResult.none(OwnershipStatus.MISSING);
        }
        if (markerValues.size() > MAX_MARKERS_PER_ZONE) {
            // More values than a rotation can justify. Refuse rather than guess which is ours.
            return VerifyResult.none(OwnershipStatus.MALFORMED);
        }

        final byte[] expected = mac(reference.key(), canonicalPayload(identity));
        final VerifyResult.Counts counts = new VerifyResult.Counts();
        int matching = 0;

        for (final String value : markerValues) {
            final OwnershipMarker marker;
            try {
                marker = OwnershipMarker.parse(value);
            } catch (final OwnershipMarker.MarkerParseException e) {
                switch (e.status()) {
                    case LEGACY_V1:
                        counts.legacy++;
                        break;
                    case UNKNOWN_VERSION:
                        counts.unknownVersion++;
                        break;
                    default:
                        counts.malformed++;
                        break;
                }
                continue;
            } catch (final RuntimeException e) {
                counts.malformed++;
                continue;
            }
            if (!MessageDigest.isEqual(marker.kid().getBytes(StandardCharsets.US_ASCII),
                                       reference.kid().getBytes(StandardCharsets.US_ASCII))) {
                counts.foreignKid++;
                continue;
            }
            // Constant-time. A timing oracle on a 32-byte MAC is not theoretical at this scale.
            if (MessageDigest.isEqual(expected, marker.mac())) {
                matching++;
            } else {
                counts.invalidMac++;
            }
        }

        if (matching > 0) {
            // A second copy of the current marker is not a stale rotation value. Every value
            // beyond the one current proof must be a structurally valid v2 marker for a foreign
            // key. Duplicate current proofs are therefore malformed, not destructive authority.
            if (matching > 1) {
                counts.malformed++;
            }
            if (counts.malformed > 0 || counts.unknownVersion > 0
                    || counts.invalidMac > 0 || counts.legacy > 0) {
                return VerifyResult.of(worst(counts), markerValues.size(), matching, counts);
            }
            // ROTATING means exactly one current proof plus one or more structurally valid
            // foreign-key v2 values. A foreign value is stale data, not an authorization proof.
            final OwnershipStatus status = counts.foreignKid > 0
                    ? OwnershipStatus.ROTATING
                    : OwnershipStatus.VALID;
            return VerifyResult.of(status, markerValues.size(), matching, counts);
        }
        return VerifyResult.of(worst(counts), markerValues.size(), 0, counts);
    }

    /**
     * Classify a zone whose {@code external_reference} is not a v2 reference.
     *
     * <p>This is the migration boundary. A v1 zone has a v1 marker and the zone name in the
     * reference column; treating that as corruption would refuse destructive operations on every
     * pre-existing zone. A readable v2 marker under an unreadable reference is real row damage.
     */
    private static VerifyResult classifyWithoutReference(final List<String> markerValues) {
        if (markerValues == null || markerValues.isEmpty()) {
            return VerifyResult.none(OwnershipStatus.MALFORMED);
        }
        if (markerValues.size() > MAX_MARKERS_PER_ZONE) {
            return VerifyResult.none(OwnershipStatus.MALFORMED);
        }
        final VerifyResult.Counts counts = new VerifyResult.Counts();
        for (final String value : markerValues) {
            try {
                OwnershipMarker.parse(value);
                // A readable v2 marker under an unreadable reference is row damage.
                counts.malformed++;
            } catch (final OwnershipMarker.MarkerParseException e) {
                switch (e.status()) {
                    case LEGACY_V1:
                        counts.legacy++;
                        break;
                    case UNKNOWN_VERSION:
                        counts.unknownVersion++;
                        break;
                    default:
                        counts.malformed++;
                        break;
                }
            } catch (final RuntimeException e) {
                counts.malformed++;
            }
        }
        final OwnershipStatus status = counts.legacy > 0
                ? OwnershipStatus.LEGACY_V1
                : OwnershipStatus.MALFORMED;
        return VerifyResult.of(status, markerValues.size(), 0, counts);
    }

    /**
     * Deterministic precedence for a set where nothing matched.
     *
     * <p>Marker order must not change the verdict, or anyone who can append a TXT value chooses
     * which failure an operator sees. Ordered most-specific-structural first: a malformed
     * marker is a worse signal than a legacy one, and both outrank absence.
     */
    private static OwnershipStatus worst(final VerifyResult.Counts counts) {
        if (counts.malformed > 0) {
            return OwnershipStatus.MALFORMED;
        }
        if (counts.unknownVersion > 0) {
            return OwnershipStatus.UNKNOWN_VERSION;
        }
        if (counts.invalidMac > 0) {
            return OwnershipStatus.INVALID_MAC;
        }
        if (counts.foreignKid > 0) {
            return OwnershipStatus.KID_MISMATCH;
        }
        if (counts.legacy > 0) {
            return OwnershipStatus.LEGACY_V1;
        }
        return OwnershipStatus.MISSING;
    }

    private static void rejectSeparators(final String value, final String what) {
        if (value.indexOf(FIELD_SEPARATOR) >= 0 || value.indexOf(';') >= 0 || value.indexOf('=') >= 0) {
            throw new IllegalArgumentException(what + " contains a reserved separator");
        }
    }
}
