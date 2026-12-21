/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.security.MessageDigest;
import java.util.Base64;

/**
 * The opaque ownership reference CloudStack keeps in {@code dns_zone.external_reference}.
 *
 * <pre>technitium-owner:v2:&lt;kid 22 chars&gt;:&lt;base64url 32-byte key, 43 chars&gt;</pre>
 *
 * <p>The key in this string is the only secret that authenticates a zone's marker. It is
 * never published, never returned by an API, never logged, and never rendered by
 * {@link #toString()}.
 *
 * <p>Parsing is deliberately unforgiving: wrong prefix, wrong version, wrong field count,
 * non-canonical Base64, wrong decoded length, or a {@code kid} that does not match the key's
 * own fingerprint are all rejected. The fingerprint check is what makes a truncated or
 * corrupted reference fail at parse time instead of producing a marker that can never
 * verify.
 */
public final class OwnershipReference {

    /** Fixed prefix. Changing it is a format break, not a rename. */
    public static final String PREFIX = "technitium-owner";

    /** Format version. v1 was the prefix-only marker and carried no reference at all. */
    public static final String VERSION = "v2";

    /** 32 bytes of key material. */
    public static final int KEY_BYTES = 32;

    /** First 16 bytes of SHA-256(key). 16 bytes encodes to 22 base64url characters. */
    public static final int KID_BYTES = 16;

    public static final int KID_CHARS = 22;
    public static final int KEY_CHARS = 43;

    /** {@code technitium-owner:v2:} + 22 + ':' + 43 = 82. Guard well above it. */
    private static final int MAX_LENGTH = 120;

    private static final String SEPARATOR = ":";

    private final String kid;
    private final byte[] key;

    private OwnershipReference(final String kid, final byte[] key) {
        this.kid = kid;
        this.key = key;
    }

    /**
     * Build a reference from raw key material, deriving the fingerprint.
     *
     * @param key exactly {@link #KEY_BYTES} bytes
     */
    public static OwnershipReference fromKey(final byte[] key) {
        if (key == null || key.length != KEY_BYTES) {
            throw new IllegalArgumentException("ownership key must be " + KEY_BYTES + " bytes");
        }
        return new OwnershipReference(fingerprint(key), key.clone());
    }

    /** Parse a persisted reference. Throws on anything that is not exactly canonical. */
    public static OwnershipReference parse(final String encoded) {
        if (encoded == null) {
            throw new IllegalArgumentException("ownership reference is absent");
        }
        if (encoded.isEmpty() || encoded.length() > MAX_LENGTH) {
            throw new IllegalArgumentException("ownership reference has an implausible length");
        }
        final String[] parts = encoded.split(SEPARATOR, -1);
        if (parts.length != 4) {
            throw new IllegalArgumentException("ownership reference must have exactly 4 fields, found " + parts.length);
        }
        if (!PREFIX.equals(parts[0])) {
            throw new IllegalArgumentException("ownership reference prefix is not " + PREFIX);
        }
        if (!VERSION.equals(parts[1])) {
            throw new IllegalArgumentException("ownership reference version is not " + VERSION);
        }
        final String kid = parts[2];
        if (kid.length() != KID_CHARS) {
            throw new IllegalArgumentException("ownership reference kid must be " + KID_CHARS + " characters");
        }
        final byte[] key = strictBase64Url(parts[3], KEY_BYTES, "ownership key");
        final String expectedKid = fingerprint(key);
        // Constant-time is unnecessary here (the kid is public), but mismatch must be fatal:
        // a reference whose fingerprint disagrees with its key can never verify a marker.
        if (!MessageDigest.isEqual(kid.getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                                   expectedKid.getBytes(java.nio.charset.StandardCharsets.US_ASCII))) {
            throw new IllegalArgumentException("ownership reference kid does not match its key fingerprint");
        }
        return new OwnershipReference(kid, key);
    }

    /** Canonical encoded form, as persisted. */
    public String encode() {
        return PREFIX + SEPARATOR + VERSION + SEPARATOR + kid + SEPARATOR + base64Url(key);
    }

    /** Non-secret fingerprint. Safe to log and to place in a DNS marker. */
    public String kid() {
        return kid;
    }

    /** Defensive copy of the key. Never log the result. */
    public byte[] key() {
        return key.clone();
    }

    /**
     * Redacted rendering. Shows the fingerprint so an operator can correlate CloudStack with
     * a marker, and nothing else.
     */
    @Override
    public String toString() {
        return "OwnershipReference[kid=" + kid + ", key=<redacted>";
    }

    // ---------------------------------------------------------------- internals

    /**
     * Base64url of the first {@link #KID_BYTES} bytes of SHA-256 over the key.
     * 128 bits of a 256-bit key is not invertible and discloses nothing usable.
     */
    static String fingerprint(final byte[] key) {
        try {
            final byte[] digest = MessageDigest.getInstance("SHA-256").digest(key);
            final byte[] truncated = new byte[KID_BYTES];
            System.arraycopy(digest, 0, truncated, 0, KID_BYTES);
            return base64Url(truncated);
        } catch (final java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    static String base64Url(final byte[] raw) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    /**
     * Decode and require the input to be the canonical encoding of exactly
     * {@code expectedBytes}: right alphabet, no padding, no trailing-bit noise, right length.
     */
    static byte[] strictBase64Url(final String text, final int expectedBytes, final String what) {
        if (text == null || text.isEmpty()) {
            throw new IllegalArgumentException(what + " is absent");
        }
        final byte[] decoded;
        try {
            decoded = Base64.getUrlDecoder().decode(text);
        } catch (final IllegalArgumentException e) {
            throw new IllegalArgumentException(what + " is not canonical base64url", e);
        }
        if (decoded.length != expectedBytes) {
            throw new IllegalArgumentException(what + " must decode to " + expectedBytes + " bytes, got " + decoded.length);
        }
        if (!base64Url(decoded).equals(text)) {
            throw new IllegalArgumentException(what + " is not canonical base64url (padding, alphabet or trailing bits)");
        }
        return decoded;
    }
}
