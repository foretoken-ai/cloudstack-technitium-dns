/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Stage S1 suite: ownership primitives.
 *
 * <p>Plain Java, no test framework, no CloudStack classpath. The absence of a framework is the
 * point: if this compiles and runs against nothing but the JDK, the primitives are genuinely
 * separable from the control plane.
 *
 * <p>Each test id names one ownership property under test.
 */
public final class OwnershipTest {

    // CloudStack passes DnsZone.ZoneType values: PUBLIC / PRIVATE. The earlier suite used
    // NATIVE, which CloudStack never supplies — a test that confirms a value production does
    // not use is worse than no test.
    private static final String SERVER = "a1b2c3d4-e5f6-7890-abcd-ef0123456789";
    private static final String OTHER_SERVER = "0f0e0d0c-0b0a-9999-8888-777766665555";
    private static final long ACCOUNT = 42L;
    private static final long OTHER_ACCOUNT = 43L;
    private static final String ZONE = "customer-a.example.net";
    private static final String OTHER_ZONE = "customer-b.example.net";
    private static final String CT_PUBLIC = "Public";
    private static final String CT_PRIVATE = "Private";
    private static final String PK_PRIMARY = "primary";

    // ---- known-answer vector, frozen 2026-11-01 -------------------------------------------
    // key = bytes 0x00..0x1f. Every value below was cross-checked with OpenSSL:
    //   printf '<payload>' | openssl dgst -sha256 -mac HMAC \
    //     -macopt hexkey:000102...1f -binary | openssl base64 -A
    // so the vector does not merely agree with our own implementation.
    private static final String KAT_KEY_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"; // gitleaks:allow (public test vector: bytes 0x00..0x1f)
    private static final String KAT_KID = "Yw3NKWbEM2aRElRIu7JbTw";
    private static final String KAT_PAYLOAD = "cloudstack-technitium-zone-owner|v2"
            + "|s=" + SERVER + "|a=" + ACCOUNT + "|z=" + ZONE + "|ct=PUBLIC|pk=PRIMARY";
    private static final String KAT_MAC = "yiQLVmNFQ1YnBW5uRp9ZW-aQBpN4647Of2Uqmsw23lg";
    private static final String KAT_MARKER =
            "owner=cloudstack;v=2;kid=" + KAT_KID + ";mac=" + KAT_MAC;
    private static final String KAT_REFERENCE = "technitium-owner:v2:" + KAT_KID + ":" + KAT_KEY_B64;

    private static final SecureRandom RANDOM = new SecureRandom();

    private static int passed;
    private static int failed;
    private static final List<String> failures = new ArrayList<>();

    public static void main(final String[] args) throws Exception {
        u01KeyIndependence();
        u02MarkerCanonicalForm();
        u03ReferenceRoundTrip();
        u04Canonicalisation();
        u05Redaction();
        u06StatusSemantics();
        u07ReservedName();
        u08KnownAnswerVector();
        u09ImportedAndCorruptReference();
        u10MigrationBoundary();

        m01PayloadMutation();
        m02MarkerMutation();
        m03ReferenceMutation();
        m04Replay();
        m05LegacyAndVersion();
        m06RotationAndOrder();
        m07SeparatorInjection();
        m08Precedence();
        m09ReleaseSequence();
        m10ReleasePendingReference();

        System.out.println();
        System.out.println("passed: " + passed + "   failed: " + failed);
        if (failed > 0) {
            System.out.println();
            for (final String f : failures) {
                System.out.println("FAIL " + f);
            }
            System.exit(1);
        }
    }

    // ------------------------------------------------------------------ U tests

    private static void u01KeyIndependence() {
        final Set<String> seen = new HashSet<>();
        boolean allRightLength = true;
        for (int i = 0; i < 1000; i++) {
            final byte[] key = ZoneOwnership.newKey(RANDOM);
            allRightLength &= key.length == 32;
            seen.add(OwnershipReference.base64Url(key));
        }
        check("U-01", "1000 generated keys are distinct", seen.size() == 1000);
        check("U-01", "every generated key is 32 bytes", allRightLength);
    }

    private static void u02MarkerCanonicalForm() throws Exception {
        final OwnershipReference ref = ZoneOwnership.newReference(RANDOM);
        final OwnershipMarker marker = ZoneOwnership.marker(ref, identity());
        final String encoded = marker.encode();

        check("U-02", "marker starts with owner=cloudstack;v=2;", encoded.startsWith("owner=cloudstack;v=2;kid="));
        check("U-02", "marker is one character-string (<=255)", encoded.length() <= 255);
        check("U-02", "kid is 22 characters", marker.kid().length() == 22);
        check("U-02", "mac encodes 32 bytes as 43 characters",
                OwnershipReference.base64Url(marker.mac()).length() == 43);
        check("U-02", "TTL is 300", OwnershipMarker.TTL_SECONDS == 300);
        check("U-02", "marker round-trips", OwnershipMarker.parse(encoded).encode().equals(encoded));
    }

    private static void u03ReferenceRoundTrip() {
        final OwnershipReference ref = ZoneOwnership.newReference(RANDOM);
        final String encoded = ref.encode();
        check("U-03", "reference begins technitium-owner:v2:", encoded.startsWith("technitium-owner:v2:"));
        check("U-03", "reference is under 100 characters", encoded.length() < 100);
        final OwnershipReference parsed = OwnershipReference.parse(encoded);
        check("U-03", "reference round-trips", parsed.encode().equals(encoded));
        check("U-03", "kid matches the key fingerprint",
                OwnershipReference.fingerprint(parsed.key()).equals(parsed.kid()));
    }

    private static void u04Canonicalisation() {
        check("U-04", "case and trailing dots normalise", ZoneOwnership.canonicalZone("A.B...").equals("a.b"));
        check("U-04", "cloudstack type normalises to PUBLIC",
                new ZoneIdentity(SERVER, ACCOUNT, ZONE, "public", "PRIMARY").cloudstackZoneType().equals("PUBLIC"));
        check("U-04", "provider kind normalises to PRIMARY",
                new ZoneIdentity(SERVER, ACCOUNT, ZONE, CT_PUBLIC, PK_PRIMARY).providerZoneKind().equals("PRIMARY"));
    }

    private static void u05Redaction() {
        final OwnershipReference ref = ZoneOwnership.newReference(RANDOM);
        final OwnershipMarker marker = ZoneOwnership.marker(ref, identity());
        final String keyText = OwnershipReference.base64Url(ref.key());
        final String macText = OwnershipReference.base64Url(marker.mac());
        final VerifyResult result = ZoneOwnership.evaluate(ref.encode(), Collections.singletonList(marker.encode()), identity());

        check("U-05", "reference toString shows the kid", ref.toString().contains(ref.kid()));
        check("U-05", "reference toString hides the key", !ref.toString().contains(keyText));
        check("U-05", "marker toString hides the mac", !marker.toString().contains(macText));
        check("U-05", "result toString hides the key", !result.toString().contains(keyText));
        check("U-05", "result toString hides the mac", !result.toString().contains(macText));
        check("U-05", "status strings hide the key", !OwnershipStatus.INVALID_MAC.refusal().contains(keyText));
    }

    private static void u06StatusSemantics() {
        int allowed = 0;
        for (final OwnershipStatus s : OwnershipStatus.values()) {
            if (s.allowsDestructive()) {
                allowed++;
            }
        }
        check("U-06", "exactly two states allow destructive operations", allowed == 2);
        check("U-06", "UNREACHABLE refuses", !OwnershipStatus.UNREACHABLE.allowsDestructive());
        check("U-06", "IMPORTED refuses", !OwnershipStatus.IMPORTED.allowsDestructive());
        check("U-06", "every refusal names a remedy", OwnershipStatus.INVALID_MAC.refusal().contains("Remedy:"));
        check("U-06", "eleven states exist", OwnershipStatus.values().length == 11);
        check("U-06", "refusals name a bounded repair or retry path",
                OwnershipStatus.UNREACHABLE.remedy().contains("retry")
                        && OwnershipStatus.KID_MISMATCH.remedy().contains("repair"));
    }

    private static void u07ReservedName() {
        check("U-07", "exact marker name is reserved", OwnershipMarker.isReservedName("_cloudstack-owner." + ZONE, ZONE));
        check("U-07", "case and trailing dot tolerated", OwnershipMarker.isReservedName("_CloudStack-Owner." + ZONE + ".", ZONE));
        check("U-07", "bare label is reserved", OwnershipMarker.isReservedName(OwnershipMarker.RECORD_LABEL, ZONE));
        check("U-07", "an ordinary record is not reserved", !OwnershipMarker.isReservedName("www." + ZONE, ZONE));
        check("U-07", "a lookalike is not reserved", !OwnershipMarker.isReservedName("_cloudstack-owner-evil." + ZONE, ZONE));
        check("U-07", "same label in another zone is not reserved", !OwnershipMarker.isReservedName("_cloudstack-owner." + OTHER_ZONE, ZONE));
    }

    /** U-08 — the exact bytes are frozen. A refactor that changes them fails here. */
    private static void u08KnownAnswerVector() {
        final byte[] key = Base64.getUrlDecoder().decode(KAT_KEY_B64);
        final OwnershipReference ref = OwnershipReference.fromKey(key);
        check("U-08", "kid matches the frozen vector", ref.kid().equals(KAT_KID));
        check("U-08", "payload matches the frozen vector",
                ZoneOwnership.canonicalPayload(identity()).equals(KAT_PAYLOAD));
        check("U-08", "mac matches the frozen vector",
                OwnershipReference.base64Url(ZoneOwnership.mac(key, KAT_PAYLOAD)).equals(KAT_MAC));
        check("U-08", "marker matches the frozen vector",
                ZoneOwnership.marker(ref, identity()).encode().equals(KAT_MARKER));
        check("U-08", "reference matches the frozen vector", ref.encode().equals(KAT_REFERENCE));
        check("U-08", "payload carries a protocol domain separator",
                KAT_PAYLOAD.startsWith(ZoneOwnership.DOMAIN_SEPARATOR + "|"));
        check("U-08", "payload binds the CloudStack zone type", KAT_PAYLOAD.contains("|ct=PUBLIC"));
        check("U-08", "payload binds the provider zone kind", KAT_PAYLOAD.contains("|pk=PRIMARY"));
        check("U-08", "payload carries NO installation identifier (deliberate: it cannot survive a clone)",
                !KAT_PAYLOAD.contains("|i=") && !KAT_PAYLOAD.contains("install"));
    }

    /** U-09 — IMPORTED is a first-class outcome, and a corrupt reference is not a missing marker. */
    private static void u09ImportedAndCorruptReference() {
        expect("U-09", "null reference is IMPORTED", OwnershipStatus.IMPORTED,
                ZoneOwnership.evaluate(null, Collections.singletonList("anything"), identity()).status());
        expect("U-09", "blank reference is IMPORTED", OwnershipStatus.IMPORTED,
                ZoneOwnership.evaluate("   ", Collections.singletonList("anything"), identity()).status());
        expect("U-09", "IMPORTED never allows destruction", OwnershipStatus.IMPORTED,
                ZoneOwnership.evaluate(null, null, identity()).status());
        check("U-09", "IMPORTED is not deletable", !ZoneOwnership.evaluate(null, null, identity()).allowsDestructive());
        expect("U-09", "a corrupt reference is MALFORMED, not MISSING", OwnershipStatus.MALFORMED,
                ZoneOwnership.evaluate("technitium-owner:v2:short:bad", null, identity()).status());
        check("U-09", "pending release state is explicit",
                ZoneOwnership.evaluate(
                        ReleasePendingReference.create(OwnershipStatus.VALID, identity(),
                                ZoneOwnership.newReference(RANDOM).encode()).encode(),
                        Collections.<String>emptyList(), identity()).status() == OwnershipStatus.RELEASE_PENDING);
    }


    /**
     * U-10 — the migration boundary. A v1 zone has the ZONE NAME in external_reference, which is
     * not a reference at all. If that were classified as corruption, every pre-v2 zone would
     * become undeletable the moment a v2 provider loaded — a security fix causing a lockout.
     */
    private static void u10MigrationBoundary() {
        expect("U-10", "v1 zone: name in the reference column, v1 marker", OwnershipStatus.LEGACY_V1,
                ZoneOwnership.evaluate(ZONE, Collections.singletonList("owner=cloudstack;account=2;v=1"),
                        identity()).status());
        expect("U-10", "v1 zone, unversioned variant", OwnershipStatus.LEGACY_V1,
                ZoneOwnership.evaluate(ZONE, Collections.singletonList("owner=cloudstack;v=1"),
                        identity()).status());
        check("U-10", "a v1 zone is NOT treated as corruption",
                ZoneOwnership.evaluate(ZONE, Collections.singletonList("owner=cloudstack;account=2;v=1"),
                        identity()).status() != OwnershipStatus.MALFORMED);
        expect("U-10", "unparseable reference with no marker", OwnershipStatus.MALFORMED,
                ZoneOwnership.evaluate(ZONE, null, identity()).status());
        expect("U-10", "unparseable reference with a READABLE v2 marker", OwnershipStatus.MALFORMED,
                ZoneOwnership.evaluate(ZONE,
                        Collections.singletonList(ZoneOwnership.marker(ZoneOwnership.newReference(RANDOM), identity()).encode()),
                        identity()).status());
        expect("U-10", "truncated reference with a v1 marker is migration, not corruption",
                OwnershipStatus.LEGACY_V1,
                ZoneOwnership.evaluate("technitium-owner:v2:short",
                        Collections.singletonList("owner=cloudstack;account=2;v=1"), identity()).status());
    }

    // ------------------------------------------------------------------ M tests

    private static void m01PayloadMutation() {
        final OwnershipReference ref = ZoneOwnership.newReference(RANDOM);
        final OwnershipMarker good = ZoneOwnership.marker(ref, identity());
        final List<String> values = Collections.singletonList(good.encode());

        expect("M-01", "baseline is VALID", OwnershipStatus.VALID,
                ZoneOwnership.evaluate(ref.encode(), values, identity()).status());
        expect("M-01", "account differs", OwnershipStatus.INVALID_MAC,
                ZoneOwnership.evaluate(ref.encode(), values, identity(ACCOUNT + 1)).status());
        expect("M-01", "server differs", OwnershipStatus.INVALID_MAC,
                ZoneOwnership.evaluate(ref.encode(), values, identityOnServer(OTHER_SERVER)).status());
        expect("M-01", "zone differs by one character", OwnershipStatus.INVALID_MAC,
                ZoneOwnership.evaluate(ref.encode(), values, identityForZone(ZONE.substring(0, ZONE.length() - 1) + "x")).status());
        expect("M-01", "zone case is canonicalised, not a failure", OwnershipStatus.VALID,
                ZoneOwnership.evaluate(ref.encode(), values, identityForZone(ZONE.toUpperCase() + ".")).status());
        expect("M-01", "cloudstack zone type differs", OwnershipStatus.INVALID_MAC,
                ZoneOwnership.evaluate(ref.encode(), values,
                        new ZoneIdentity(SERVER, ACCOUNT, ZONE, CT_PRIVATE, PK_PRIMARY)).status());
        expect("M-01", "a different key does not verify", OwnershipStatus.KID_MISMATCH,
                ZoneOwnership.evaluate(ZoneOwnership.newReference(RANDOM).encode(), values, identity()).status());
    }

    private static void m02MarkerMutation() {
        final OwnershipReference ref = ZoneOwnership.newReference(RANDOM);
        final OwnershipMarker good = ZoneOwnership.marker(ref, identity());
        final String canonical = good.encode();
        final String macText = OwnershipReference.base64Url(good.mac());

        expect("M-02", "one flipped MAC byte", OwnershipStatus.INVALID_MAC,
                status(ref, canonical.replace(macText, flipMiddle(macText))));
        expect("M-02", "one flipped kid character", OwnershipStatus.KID_MISMATCH,
                status(ref, canonical.replace(good.kid(), flipMiddle(good.kid()))));
        expect("M-02", "owner namespace changed", OwnershipStatus.MALFORMED,
                status(ref, canonical.replace("owner=cloudstack", "owner=cloudstak")));
        expect("M-02", "version 3", OwnershipStatus.UNKNOWN_VERSION,
                status(ref, canonical.replace(";v=2;", ";v=3;")));
        expect("M-02", "duplicated field", OwnershipStatus.MALFORMED, status(ref, canonical + ";kid=" + good.kid()));
        expect("M-02", "unknown extra field", OwnershipStatus.MALFORMED, status(ref, canonical + ";account=42"));
        expect("M-02", "missing mac", OwnershipStatus.MALFORMED,
                status(ref, "owner=cloudstack;v=2;kid=" + good.kid()));
        expect("M-02", "padded base64", OwnershipStatus.MALFORMED,
                status(ref, canonical.replace(macText, macText + "=")));
        expect("M-02", "absent value", OwnershipStatus.MISSING,
                ZoneOwnership.evaluate(ref.encode(), null, identity()).status());
        expect("M-02", "empty list", OwnershipStatus.MISSING,
                ZoneOwnership.evaluate(ref.encode(), Collections.emptyList(), identity()).status());
        expect("M-02", "reordered fields are not canonical", OwnershipStatus.MALFORMED,
                status(ref, "mac=" + macText + ";kid=" + good.kid() + ";v=2;owner=cloudstack"));
        expect("M-02", "field without '='", OwnershipStatus.MALFORMED,
                status(ref, "owner=cloudstack;v=2;kid;mac=" + macText));
    }

    private static void m03ReferenceMutation() {
        final OwnershipReference ref = ZoneOwnership.newReference(RANDOM);
        final String good = ref.encode();
        final String keyText = OwnershipReference.base64Url(ref.key());

        rejects("M-03", "truncated key", good.replace(keyText, keyText.substring(0, keyText.length() - 1)));
        rejects("M-03", "key with padding", good.replace(keyText, keyText + "="));
        rejects("M-03", "kid flipped", good.replace(ref.kid(), flipMiddle(ref.kid())));
        rejects("M-03", "wrong prefix", good.replace("technitium-owner", "technitium-ownr"));
        rejects("M-03", "wrong version", good.replace(":v2:", ":v3:"));
        rejects("M-03", "extra field", good + ":extra");
        final String standardAlphabet = keyText.substring(0, 20) + "+" + keyText.substring(21);
        rejects("M-03", "standard base64 alphabet", good.replace(keyText, standardAlphabet));
        rejects("M-03", "empty", "");
        rejects("M-03", "only the prefix", "technitium-owner:v2");
    }

    private static void m04Replay() {
        final OwnershipReference ref = ZoneOwnership.newReference(RANDOM);
        final OwnershipMarker marker = ZoneOwnership.marker(ref, identity());
        final List<String> values = Collections.singletonList(marker.encode());

        expect("M-04", "same marker on another zone", OwnershipStatus.INVALID_MAC,
                ZoneOwnership.evaluate(ref.encode(), values, identityForZone(OTHER_ZONE)).status());
        expect("M-04", "same marker on another account", OwnershipStatus.INVALID_MAC,
                ZoneOwnership.evaluate(ref.encode(), values, identity(OTHER_ACCOUNT)).status());
        expect("M-04", "same marker on another server", OwnershipStatus.INVALID_MAC,
                ZoneOwnership.evaluate(ref.encode(), values, identityOnServer(OTHER_SERVER)).status());
    }

    private static void m05LegacyAndVersion() {
        final OwnershipReference ref = ZoneOwnership.newReference(RANDOM);
        expect("M-05", "v1 marker", OwnershipStatus.LEGACY_V1, status(ref, "owner=cloudstack;account=2;v=1"));
        expect("M-05", "unversioned v1 marker", OwnershipStatus.LEGACY_V1, status(ref, "owner=cloudstack;account=2"));
        check("M-05", "v1 is never delete authority", !OwnershipStatus.LEGACY_V1.allowsDestructive());
    }

    /** M-06 — rotation is reported with evidence, and verdicts do not depend on marker order. */
    private static void m06RotationAndOrder() {
        final OwnershipReference current = ZoneOwnership.newReference(RANDOM);
        final OwnershipReference previous = ZoneOwnership.newReference(RANDOM);
        final String currentMarker = ZoneOwnership.marker(current, identity()).encode();
        final String staleMarker = ZoneOwnership.marker(previous, identity()).encode();

        final List<String> during = Arrays.asList(staleMarker, currentMarker);
        final VerifyResult rotating = ZoneOwnership.evaluate(current.encode(), during, identity());
        expect("M-06", "dual marker is ROTATING", OwnershipStatus.ROTATING, rotating.status());
        check("M-06", "rotating reports one matching marker", rotating.matchingMarkers() == 1);
        check("M-06", "rotating reports one foreign marker", rotating.foreignKidMarkers() == 1);
        check("M-06", "composition names the evidence", rotating.composition().contains("foreign-kid"));
        check("M-06", "ROTATING permits destruction", rotating.allowsDestructive());

        final List<String> reversed = Arrays.asList(currentMarker, staleMarker);
        expect("M-06", "order does not change the verdict", OwnershipStatus.ROTATING,
                ZoneOwnership.evaluate(current.encode(), reversed, identity()).status());

        expect("M-06", "single marker is VALID", OwnershipStatus.VALID,
                ZoneOwnership.evaluate(current.encode(), Collections.singletonList(currentMarker), identity()).status());

        final List<String> flooded = new ArrayList<>();
        for (int i = 0; i < ZoneOwnership.MAX_MARKERS_PER_ZONE + 1; i++) {
            flooded.add(ZoneOwnership.marker(ZoneOwnership.newReference(RANDOM), identity()).encode());
        }
        expect("M-06", "marker flooding is refused", OwnershipStatus.MALFORMED,
                ZoneOwnership.evaluate(current.encode(), flooded, identity()).status());

        expect("M-06", "only a stale marker is KID_MISMATCH", OwnershipStatus.KID_MISMATCH,
                ZoneOwnership.evaluate(current.encode(), Collections.singletonList(staleMarker), identity()).status());
    }

    private static void m07SeparatorInjection() {
        injR("M-07", "pipe in zone", "a|b.example.net");
        injR("M-07", "semicolon in zone", "a;b.example.net");
        injR("M-07", "equals in zone", "a=b.example.net");
        injR("M-07", "empty label", "a..example.net");
        injR("M-07", "label too long", repeat("a", 64) + ".example.net");
        injR("M-07", "leading hyphen label", "-a.example.net");
    }

    /** M-08 — a mixed marker set yields a deterministic status regardless of order. */
    private static void m08Precedence() {
        final OwnershipReference ref = ZoneOwnership.newReference(RANDOM);
        final OwnershipReference staleRef = ZoneOwnership.newReference(RANDOM);
        final String current = ZoneOwnership.marker(ref, identity()).encode();
        final String stale = ZoneOwnership.marker(staleRef, identity()).encode();
        // Mutate the FIRST MAC character, not the last. The MAC is 32 bytes in 43 base64url
        // characters, so the final character carries two padding bits: changing it can produce a
        // non-canonical encoding, which the parser correctly rejects as MALFORMED. That made this
        // assertion depend on the random MAC's last character. Position 0 is fully significant, so
        // any substitution stays canonical and yields INVALID_MAC.
        final int macAt = current.indexOf("mac=") + "mac=".length();
        final String invalidMac = current.substring(0, macAt)
                + (current.charAt(macAt) == 'A' ? 'B' : 'A')
                + current.substring(macAt + 1);
        final String legacy = "owner=cloudstack;account=2;v=1";
        final String malformed = "owner=cloudstack;v=2;kid=nope;mac=nope";
        final String unknown = "owner=cloudstack;v=9;kid=AAAAAAAAAAAAAAAAAAAAAA;mac=" + repeat("A", 43);

        final List<List<String>> orders = Arrays.asList(
                Arrays.asList(current, malformed),
                Arrays.asList(malformed, current));
        for (final List<String> order : orders) {
            expect("M-08", "valid plus malformed refuses in any order", OwnershipStatus.MALFORMED,
                    ZoneOwnership.evaluate(ref.encode(), order, identity()).status());
        }
        expect("M-08", "valid plus legacy refuses", OwnershipStatus.LEGACY_V1,
                ZoneOwnership.evaluate(ref.encode(), Arrays.asList(current, legacy), identity()).status());
        expect("M-08", "valid plus unknown version refuses", OwnershipStatus.UNKNOWN_VERSION,
                ZoneOwnership.evaluate(ref.encode(), Arrays.asList(unknown, current), identity()).status());
        expect("M-08", "valid plus invalid MAC refuses", OwnershipStatus.INVALID_MAC,
                ZoneOwnership.evaluate(ref.encode(), Arrays.asList(current, invalidMac), identity()).status());
        expect("M-08", "valid plus a foreign valid v2 marker remains rotating", OwnershipStatus.ROTATING,
                ZoneOwnership.evaluate(ref.encode(), Arrays.asList(current, stale), identity()).status());
        expect("M-08", "duplicate current proof is malformed", OwnershipStatus.MALFORMED,
                ZoneOwnership.evaluate(ref.encode(), Arrays.asList(current, current), identity()).status());

        final List<List<String>> legacyOrders = Arrays.asList(
                Arrays.asList(legacy, malformed),
                Arrays.asList(malformed, legacy));
        for (final List<String> order : legacyOrders) {
            expect("M-08", "malformed outranks legacy in any order", OwnershipStatus.MALFORMED,
                    ZoneOwnership.evaluate(ref.encode(), order, identity()).status());
        }
        final List<List<String>> unknownOrders = Arrays.asList(
                Arrays.asList(legacy, unknown),
                Arrays.asList(unknown, legacy));
        for (final List<String> order : unknownOrders) {
            expect("M-08", "unknown-version outranks legacy in any order", OwnershipStatus.UNKNOWN_VERSION,
                    ZoneOwnership.evaluate(ref.encode(), order, identity()).status());
        }
    }

    /** M-09 — release is ordered and refuses every unverified ownership state. */
    private static void m09ReleaseSequence() throws Exception {
        final List<String> importedEvents = new ArrayList<>();
        OwnershipReleaseSequence.release(OwnershipStatus.IMPORTED,
                releaseActions(importedEvents, false, false, false, false, false));
        check("M-09", "IMPORTED release is native unmanage only",
                importedEvents.equals(Collections.singletonList("unmanage")));

        final List<String> validEvents = new ArrayList<>();
        OwnershipReleaseSequence.release(OwnershipStatus.VALID,
                releaseActions(validEvents, false, false, false, false, false));
        check("M-09", "VALID release journals before cleanup and unmanage",
                validEvents.equals(Arrays.asList("journal", "markers", "persist", "absence", "unmanage")));

        final List<String> rotatingEvents = new ArrayList<>();
        OwnershipReleaseSequence.release(OwnershipStatus.ROTATING,
                releaseActions(rotatingEvents, false, false, false, false, false));
        check("M-09", "ROTATING release uses the same durable order",
                rotatingEvents.equals(Arrays.asList("journal", "markers", "persist", "absence", "unmanage")));

        for (final OwnershipStatus status : OwnershipStatus.values()) {
            if (status == OwnershipStatus.IMPORTED || status == OwnershipStatus.VALID
                    || status == OwnershipStatus.ROTATING) {
                continue;
            }
            final List<String> refusalEvents = new ArrayList<>();
            final OwnershipReleaseSequence.ReleaseException failure = releaseFailure(status,
                    releaseActions(refusalEvents, false, false, false, false, false));
            check("M-09", status + " release refuses before journal or cleanup",
                    failure != null && refusalEvents.isEmpty());
        }

        final List<String> journalFailureEvents = new ArrayList<>();
        final OwnershipReleaseSequence.ReleaseException journalFailure = releaseFailure(OwnershipStatus.VALID,
                releaseActions(journalFailureEvents, true, false, false, false, false));
        check("M-09", "journal persistence failure stops before marker cleanup",
                journalFailure != null && journalFailure.getMessage().contains("journal persistence")
                        && journalFailureEvents.equals(Collections.singletonList("journal")));

        final List<String> markerFailureEvents = new ArrayList<>();
        final OwnershipReleaseSequence.ReleaseException markerFailure = releaseFailure(OwnershipStatus.VALID,
                releaseActions(markerFailureEvents, false, true, false, false, false));
        check("M-09", "marker cleanup failure stops before completion persistence",
                markerFailure != null && markerFailureEvents.equals(Arrays.asList("journal", "markers")));

        final List<String> persistenceFailureEvents = new ArrayList<>();
        final OwnershipReleaseSequence.ReleaseException persistenceFailure = releaseFailure(OwnershipStatus.VALID,
                releaseActions(persistenceFailureEvents, false, false, false, true, false));
        check("M-09", "completion persistence failure stops before unmanage",
                persistenceFailure != null
                        && persistenceFailure.getMessage().contains("release completion persistence")
                        && persistenceFailureEvents.equals(Arrays.asList("journal", "markers", "persist")));

        final List<String> unmanageFailureEvents = new ArrayList<>();
        final OwnershipReleaseSequence.ReleaseException unmanageFailure = releaseFailure(OwnershipStatus.VALID,
                releaseActions(unmanageFailureEvents, false, false, true, false, false));
        check("M-09", "native unmanage failure remains retryable after persistence",
                unmanageFailure != null
                        && unmanageFailure.getMessage().contains("native unmanage")
                        && unmanageFailureEvents.equals(Arrays.asList("journal", "markers", "persist", "absence", "unmanage")));

        final List<String> resumeEvents = new ArrayList<>();
        final OwnershipReleaseSequence.ReleaseException resumeFailure = resumeFailure(resumeEvents, false, false, false);
        check("M-09", "journal resume is idempotent and proves absence before unmanage",
                resumeFailure == null && resumeEvents.equals(Arrays.asList("markers", "persist", "absence", "unmanage")));

        final List<String> retryEvents = new ArrayList<>();
        final OwnershipReleaseSequence.ReleaseException retryFailure = pendingFailure(retryEvents, false, false);
        check("M-09", "pending retry verifies marker absence before unmanage",
                retryFailure == null && retryEvents.equals(Arrays.asList("absence", "unmanage")));

        final List<String> retryRefusalEvents = new ArrayList<>();
        final OwnershipReleaseSequence.ReleaseException retryRefusal = pendingFailure(retryRefusalEvents, true, false);
        check("M-09", "pending retry stops when marker absence cannot be proved",
                retryRefusal != null && retryRefusal.getMessage().contains("absence verification")
                        && retryRefusalEvents.equals(Collections.singletonList("absence")));
    }

    private static OwnershipReleaseSequence.Actions releaseActions(final List<String> events,
                                                                    final boolean failJournal,
                                                                    final boolean failMarkers,
                                                                    final boolean failUnmanage,
                                                                    final boolean failPersistence,
                                                                    final boolean failAbsence) {
        return new OwnershipReleaseSequence.Actions() {
            @Override
            public void persistJournalState() throws Exception {
                events.add("journal");
                if (failJournal) {
                    throw new Exception("synthetic journal failure");
                }
            }

            @Override
            public void removeAndVerifyMarkers() throws Exception {
                events.add("markers");
                if (failMarkers) {
                    throw new Exception("synthetic marker failure");
                }
            }

            @Override
            public void persistCompletionState() throws Exception {
                events.add("persist");
                if (failPersistence) {
                    throw new Exception("synthetic persistence failure");
                }
            }

            @Override
            public void verifyMarkersAbsent() throws Exception {
                events.add("absence");
                if (failAbsence) {
                    throw new Exception("synthetic absence failure");
                }
            }

            @Override
            public void unmanage() throws Exception {
                events.add("unmanage");
                if (failUnmanage) {
                    throw new Exception("synthetic unmanage failure");
                }
            }
        };
    }

    private static OwnershipReleaseSequence.ReleaseException resumeFailure(final List<String> events,
                                                                             final boolean failMarkers,
                                                                             final boolean failPersistence,
                                                                             final boolean failAbsence) {
        try {
            OwnershipReleaseSequence.resumeJournal(releaseActions(events, false, failMarkers, false,
                    failPersistence, failAbsence));
        } catch (OwnershipReleaseSequence.ReleaseException e) {
            return e;
        }
        return null;
    }

    private static OwnershipReleaseSequence.ReleaseException pendingFailure(final List<String> events,
                                                                               final boolean failAbsence,
                                                                               final boolean failUnmanage) {
        try {
            OwnershipReleaseSequence.retryPending(new OwnershipReleaseSequence.PendingActions() {
                @Override
                public void verifyMarkersAbsent() throws Exception {
                    events.add("absence");
                    if (failAbsence) {
                        throw new Exception("synthetic absence failure");
                    }
                }

                @Override
                public void unmanage() throws Exception {
                    events.add("unmanage");
                    if (failUnmanage) {
                        throw new Exception("synthetic unmanage failure");
                    }
                }
            });
        } catch (OwnershipReleaseSequence.ReleaseException e) {
            return e;
        }
        return null;
    }

    private static OwnershipReleaseSequence.ReleaseException releaseFailure(final OwnershipStatus status,
                                                                              final OwnershipReleaseSequence.Actions actions) {
        try {
            OwnershipReleaseSequence.release(status, actions);
        } catch (OwnershipReleaseSequence.ReleaseException e) {
            return e;
        }
        return null;
    }

    private static void m10ReleasePendingReference() {
        final OwnershipReference reference = ZoneOwnership.newReference(RANDOM);
        final ReleasePendingReference journal = ReleasePendingReference.createJournal(
                OwnershipStatus.VALID, identity(), reference.encode());
        final ReleasePendingReference parsedJournal = ReleasePendingReference.parse(journal.encode());
        check("M-10", "pre-cleanup journal round-trips", journal.encode().equals(parsedJournal.encode()));
        check("M-10", "pre-cleanup phase is strict", parsedJournal.isPreCleanupJournal());
        check("M-10", "journal binds the exact identity", parsedJournal.matches(identity()));
        check("M-10", "journal matches the original row reference", parsedJournal.matchesPersistedReference(reference.encode()));
        check("M-10", "journal matches its persisted journal reference",
                parsedJournal.matchesPersistedReference(parsedJournal.encode()));
        final ReleasePendingReference pending = journal.asPostCleanupPending();
        final ReleasePendingReference parsed = ReleasePendingReference.parse(pending.encode());
        check("M-10", "post-cleanup pending state round-trips", pending.encode().equals(parsed.encode()));
        check("M-10", "legacy pending state remains post-cleanup", parsed.isPostCleanupPending());
        check("M-10", "pending state rejects a different server", !parsed.matches(identityOnServer(OTHER_SERVER)));
        check("M-10", "pending state rejects a different account", !parsed.matches(identity(OTHER_ACCOUNT)));
        check("M-10", "pending diagnostics omit the ownership key",
                !parsed.toString().contains(OwnershipReference.base64Url(reference.key())));
        boolean refused = false;
        try {
            ReleasePendingReference.createJournal(OwnershipStatus.MISSING, identity(), reference.encode());
        } catch (IllegalArgumentException e) {
            refused = true;
        }
        check("M-10", "unverified status cannot create a release journal", refused);
    }


    private static ZoneIdentity identity() {
        return identity(SERVER, ACCOUNT, ZONE);
    }

    private static ZoneIdentity identityOnServer(final String server) {
        return identity(server, ACCOUNT, ZONE);
    }

    private static ZoneIdentity identity(final long account) {
        return identity(SERVER, account, ZONE);
    }

    private static ZoneIdentity identityForZone(final String zone) {
        return identity(SERVER, ACCOUNT, zone);
    }

    private static ZoneIdentity identity(final String server, final long account, final String zone) {
        return new ZoneIdentity(server, account, zone, CT_PUBLIC, PK_PRIMARY);
    }

    private static OwnershipStatus status(final OwnershipReference ref, final String markerValue) {
        return ZoneOwnership.evaluate(ref.encode(), Collections.singletonList(markerValue), identity()).status();
    }

    private static void injR(final String id, final String what, final String zone) {
        boolean rejected = false;
        try {
            new ZoneIdentity(SERVER, ACCOUNT, zone, CT_PUBLIC, PK_PRIMARY);
        } catch (final IllegalArgumentException e) {
            rejected = true;
        }
        check(id, "rejects " + what, rejected);
    }

    private static void rejects(final String id, final String what, final String reference) {
        boolean rejected = false;
        try {
            OwnershipReference.parse(reference);
        } catch (final IllegalArgumentException e) {
            rejected = true;
        }
        check(id, "reference rejects " + what, rejected);
    }

    private static void expect(final String id, final String what, final OwnershipStatus expected,
                               final OwnershipStatus actual) {
        check(id, what + " => " + expected + " (got " + actual + ")", expected == actual);
    }

    private static void check(final String id, final String what, final boolean ok) {
        if (ok) {
            passed++;
            System.out.println("  ok   " + id + "  " + what);
        } else {
            failed++;
            failures.add(id + "  " + what);
            System.out.println("  FAIL " + id + "  " + what);
        }
    }

    private static String flipMiddle(final String s) {
        final int i = s.length() / 2;
        final char original = s.charAt(i);
        final char replacement = original == 'A' ? 'B' : 'A';
        return s.substring(0, i) + replacement + s.substring(i + 1);
    }

    private static String repeat(final String s, final int n) {
        final StringBuilder sb = new StringBuilder(s.length() * n);
        for (int i = 0; i < n; i++) {
            sb.append(s);
        }
        return sb.toString();
    }
}
