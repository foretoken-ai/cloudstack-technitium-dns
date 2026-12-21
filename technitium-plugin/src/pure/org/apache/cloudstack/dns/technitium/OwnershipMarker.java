/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The reserved TXT record that proves CloudStack and DNS still agree about a zone.
 *
 * <pre>_cloudstack-owner.&lt;zone&gt;  300 IN TXT  "owner=cloudstack;v=2;kid=&lt;22&gt;;mac=&lt;43&gt;"</pre>
 *
 * <p>Nothing in this value identifies a tenant: the account id, the account name, the server
 * and the key are all HMAC inputs, never published fields.
 *
 * <p>Parsing rejects anything that is not unambiguous — unknown keys, duplicated keys, a
 * missing field, a non-canonical Base64 encoding, or an over-long value. Ambiguity is how a
 * marker forger wins, so "close enough" is not a parse outcome here.
 */
public final class OwnershipMarker {

    /** Reserved label. RFC 8552 application-scoped: an underscore label can never collide with a host name. */
    public static final String RECORD_LABEL = "_cloudstack-owner";

    /** Only this namespace value is accepted, lowercase and exact. */
    public static final String OWNER = "cloudstack";

    /** Marker format version written by this build. */
    public static final String VERSION = "2";

    /** v1 markers carried no proof and must never be delete authority. */
    public static final String LEGACY_VERSION = "1";

    /** TTL for the marker record. Short so a rotation converges quickly across resolvers. */
    public static final int TTL_SECONDS = 300;

    /** DNS character-string limit. */
    public static final int MAX_CHARACTER_STRING = 255;

    private static final String FIELD_SEPARATOR = ";";
    private static final String VALUE_SEPARATOR = "=";

    private static final String K_OWNER = "owner";
    private static final String K_VERSION = "v";
    private static final String K_KID = "kid";
    private static final String K_MAC = "mac";

    private final String kid;
    private final byte[] mac;

    private OwnershipMarker(final String kid, final byte[] mac) {
        this.kid = kid;
        this.mac = mac;
    }

    /** Build a marker from a fingerprint and a MAC. */
    public static OwnershipMarker of(final String kid, final byte[] mac) {
        if (kid == null || kid.length() != OwnershipReference.KID_CHARS) {
            throw new IllegalArgumentException("marker kid must be " + OwnershipReference.KID_CHARS + " characters");
        }
        // Re-validate the kid through the strict decoder so a caller cannot smuggle a
        // non-canonical fingerprint into a record we are about to publish.
        OwnershipReference.strictBase64Url(kid, OwnershipReference.KID_BYTES, "marker kid");
        if (mac == null || mac.length != 32) {
            throw new IllegalArgumentException("marker mac must be 32 bytes");
        }
        return new OwnershipMarker(kid, mac.clone());
    }

    /** Canonical TXT value, as written to Technitium. */
    public String encode() {
        return K_OWNER + VALUE_SEPARATOR + OWNER
                + FIELD_SEPARATOR + K_VERSION + VALUE_SEPARATOR + VERSION
                + FIELD_SEPARATOR + K_KID + VALUE_SEPARATOR + kid
                + FIELD_SEPARATOR + K_MAC + VALUE_SEPARATOR + OwnershipReference.base64Url(mac);
    }

    public String kid() {
        return kid;
    }

    /** Defensive copy. Never log. */
    public byte[] mac() {
        return mac.clone();
    }

    /** Redacted rendering: fingerprint only. */
    @Override
    public String toString() {
        return "OwnershipMarker[kid=" + kid + ", mac=<redacted>";
    }

    /** The FQDN of the marker inside a given zone. */
    public static String recordName(final String canonicalZone) {
        return RECORD_LABEL + "." + canonicalZone;
    }

    /**
     * True when {@code name} is the reserved marker name inside {@code canonicalZone}, or the
     * marker label at all. Used to refuse tenant writes and to hide the record from listings.
     */
    public static boolean isReservedName(final String name, final String canonicalZone) {
        if (name == null) {
            return false;
        }
        final String n = stripTrailingDot(name.toLowerCase(java.util.Locale.ROOT));
        if (n.equals(RECORD_LABEL)) {
            return true;
        }
        if (canonicalZone == null) {
            return n.startsWith(RECORD_LABEL + ".");
        }
        final String zone = stripTrailingDot(canonicalZone.toLowerCase(java.util.Locale.ROOT));
        return n.equals(RECORD_LABEL + "." + zone);
    }

    /**
     * Parse a TXT value.
     *
     * @throws MarkerParseException carrying the {@link OwnershipStatus} that describes the
     *         failure, so the caller never has to infer a state from an exception message
     */
    public static OwnershipMarker parse(final String value) throws MarkerParseException {
        if (value == null || value.isEmpty()) {
            throw new MarkerParseException(OwnershipStatus.MALFORMED, "marker value is absent");
        }
        if (value.length() > MAX_CHARACTER_STRING) {
            throw new MarkerParseException(OwnershipStatus.MALFORMED,
                    "marker exceeds " + MAX_CHARACTER_STRING + " bytes");
        }

        final Map<String, String> fields = new LinkedHashMap<>();
        for (final String field : value.split(FIELD_SEPARATOR, -1)) {
            if (field.isEmpty()) {
                throw new MarkerParseException(OwnershipStatus.MALFORMED, "marker contains an empty field");
            }
            final int eq = field.indexOf(VALUE_SEPARATOR);
            if (eq <= 0 || eq == field.length() - 1) {
                throw new MarkerParseException(OwnershipStatus.MALFORMED, "marker field is not key=value");
            }
            final String key = field.substring(0, eq);
            final String val = field.substring(eq + 1);
            if (fields.containsKey(key)) {
                throw new MarkerParseException(OwnershipStatus.MALFORMED, "marker repeats field '" + key + "'");
            }
            fields.put(key, val);
        }

        final String owner = fields.get(K_OWNER);
        if (!OWNER.equals(owner)) {
            throw new MarkerParseException(OwnershipStatus.MALFORMED,
                    "marker namespace is not '" + OWNER + "'");
        }

        // Version handling comes first: a v1 marker has a different field set (owner/account/v)
        // and must be classified as legacy rather than as "unknown key 'account'".
        final String version = fields.get(K_VERSION);
        if (LEGACY_VERSION.equals(version)) {
            throw new MarkerParseException(OwnershipStatus.LEGACY_V1, "marker is version 1 (no proof)");
        }
        if (version == null) {
            if (fields.containsKey("account")) {
                throw new MarkerParseException(OwnershipStatus.LEGACY_V1, "marker looks like an unversioned v1 marker");
            }
            throw new MarkerParseException(OwnershipStatus.MALFORMED, "marker has no version field");
        }
        if (!VERSION.equals(version)) {
            throw new MarkerParseException(OwnershipStatus.UNKNOWN_VERSION, "marker version '" + version + "' is not supported");
        }

        for (final String key : fields.keySet()) {
            if (!K_OWNER.equals(key) && !K_VERSION.equals(key) && !K_KID.equals(key) && !K_MAC.equals(key)) {
                throw new MarkerParseException(OwnershipStatus.MALFORMED, "marker has unknown field '" + key + "'");
            }
        }

        final String kid = fields.get(K_KID);
        final String macText = fields.get(K_MAC);
        if (kid == null || macText == null) {
            throw new MarkerParseException(OwnershipStatus.MALFORMED, "marker is missing kid or mac");
        }
        final byte[] kidBytes;
        final byte[] mac;
        try {
            kidBytes = OwnershipReference.strictBase64Url(kid, OwnershipReference.KID_BYTES, "marker kid");
            mac = OwnershipReference.strictBase64Url(macText, 32, "marker mac");
        } catch (final IllegalArgumentException e) {
            throw new MarkerParseException(OwnershipStatus.MALFORMED, e.getMessage());
        }
        // Re-emit through the canonical encoder: anything that does not round-trip is rejected.
        final OwnershipMarker marker = new OwnershipMarker(OwnershipReference.base64Url(kidBytes), mac);
        if (!marker.encode().equals(value)) {
            throw new MarkerParseException(OwnershipStatus.MALFORMED, "marker is not in canonical form");
        }
        return marker;
    }

    private static String stripTrailingDot(final String s) {
        return s.endsWith(".") ? s.substring(0, s.length() - 1) : s;
    }

    /** Parse failure carrying the state that describes it. */
    public static final class MarkerParseException extends Exception {
        private static final long serialVersionUID = 1L;
        private final OwnershipStatus status;

        MarkerParseException(final OwnershipStatus status, final String message) {
            super(message);
            this.status = status;
        }

        public OwnershipStatus status() {
            return status;
        }
    }
}
