/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.apache.cloudstack.dns.DnsRecord;
import org.apache.cloudstack.dns.DnsServer;
import org.apache.cloudstack.dns.DnsZone;
import org.apache.cloudstack.dns.exception.DnsProviderException;
import org.apache.logging.log4j.Logger;

/**
 * Loopback HTTP tests for provisioning profiles in the real provider adapter.
 *
 * <p>CloudStack and Jackson types in {@code test/fake-cloudstack} are compile-only test doubles.
 * This test neither contacts a real DNS server nor writes any real zone.
 */
public final class TechnitiumProviderProvisioningTest {

    private static final String ZONE = "tenant.example.internal";
    private static final String CATALOG = "catalog.example.internal";
    private static final String API_TOKEN = "api-token-sentinel-not-in-url";
    private static final List<String> AUTHORITIES = Arrays.asList(
            "ns1.example.internal", "ns2.example.internal");

    private static int passed;
    private static int failed;

    private TechnitiumProviderProvisioningTest() { }

    public static void main(final String[] args) throws Exception {
        importOnlyAndMalformedProfilesMakeNoHttpRequest();
        overLimitProfileMakesNoHttpRequest();
        publicTechnitiumRowsMakeNoHttpRequest();
        catalogPreflightRefusesMissingOrWrongType();
        createFailuresAreClassifiedWithoutUnsafeCompensation();
        catalogCreatesAndProvesEveryBoundary();
        catalogFailuresCompensateOnlyProvenCreates();
        noAdoptionOrCompensationForExistingOrMismatchedCreate();
        primaryHasNoCatalogOrAuthorityClaim();
        importedZonesKeepNullExternalReferenceSemantics();
        releaseMarkersRequireProofAndEmptyReadback();
        releaseRefusalStatesMakeNoMarkerDeletes();
        tokensAndMarkersStayOutOfFailures();
        result();
    }

    private static void importOnlyAndMalformedProfilesMakeNoHttpRequest() throws Exception {
        try (FakeTechnitium fake = new FakeTechnitium()) {
            final DnsProviderException refusal = expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    new TechnitiumProvider(scriptedVerifier(fake, ReplyMode.SUCCESS)).provisionZone(
                            server(fake, Collections.<String, String>emptyMap(), AUTHORITIES), zone());
                }
            });
            check("F-01", "default import-only returns the profile stage code",
                    TechnitiumProvider.DNS_PROVISION_PROFILE_REFUSED.equals(refusal.getMessage()));
            check("F-01", "default import-only made zero HTTP requests", fake.requests.isEmpty());
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            final Map<String, String> malformed = detail(
                    TechnitiumProvisioningProfile.DETAIL_MODE, "catalog",
                    TechnitiumProvisioningProfile.DETAIL_CATALOG_ZONE, CATALOG);
            final DnsProviderException refusal = expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    new TechnitiumProvider(scriptedVerifier(fake, ReplyMode.SUCCESS)).provisionZone(
                            server(fake, malformed, Collections.singletonList(AUTHORITIES.get(0))), zone());
                }
            });
            check("F-02", "malformed profile returns the profile stage code",
                    TechnitiumProvider.DNS_PROVISION_PROFILE_REFUSED.equals(refusal.getMessage()));
            check("F-02", "malformed catalog profile made zero HTTP requests", fake.requests.isEmpty());
        }
    }

    private static void overLimitProfileMakesNoHttpRequest() throws Exception {
        try (FakeTechnitium fake = new FakeTechnitium()) {
            final List<String> tooManyAuthorities = new ArrayList<>(AUTHORITIES);
            while (tooManyAuthorities.size() <= TechnitiumProvisioningProfile.MAX_AUTHORITIES) {
                tooManyAuthorities.add("ns" + (tooManyAuthorities.size() + 1) + ".example.internal");
            }
            expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider(fake, ReplyMode.SUCCESS).provisionZone(
                            server(fake, catalogDetails(), tooManyAuthorities), zone());
                }
            });
            check("F-02", "over-limit catalog profile made zero HTTP requests", fake.requests.isEmpty());
        }
    }

    private static void publicTechnitiumRowsMakeNoHttpRequest() throws Exception {
        try (FakeTechnitium fake = new FakeTechnitium()) {
            final TechnitiumProvider provider = provider(fake, ReplyMode.SUCCESS);
            final DnsServer publicServer = server(fake, primaryDetails(), AUTHORITIES, true);
            final DnsRecord record = new DnsRecord("host", DnsRecord.RecordType.A,
                    Collections.singletonList("192.0.2.10"), 3600);
            final DnsProviderException refusal = expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider.provisionZone(publicServer, zone());
                }
            });
            check("F-10", "public Technitium server provisioning is refused",
                    TechnitiumProvider.DNS_PROVISION_PROFILE_REFUSED.equals(refusal.getMessage()));
            check("F-10", "public Technitium server cannot confirm an existing zone for import",
                    !provider.dnsZoneExists(publicServer, zone()));
            expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider.deleteZone(publicServer, zone());
                }
            });
            expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider.updateZone(publicServer, zone());
                }
            });
            expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider.addRecord(publicServer, zone(), record);
                }
            });
            expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider.listRecords(publicServer, zone());
                }
            });
            expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider.dnsRecordExists(publicServer, zone(), record.getName(),
                            record.getType().name());
                }
            });
            expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider.updateRecord(publicServer, zone(), record);
                }
            });
            expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider.deleteRecord(publicServer, zone(), record);
                }
            });
            check("F-10", "public Technitium server blocks zone and record operations",
                    fake.requests.isEmpty());
        }
    }

    private static void catalogPreflightRefusesMissingOrWrongType() throws Exception {
        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.catalogPresent = false;
            final DnsProviderException missing = expectFailure(new ProvisionCall(fake, ReplyMode.SUCCESS));
            check("F-03", "missing catalog is classified",
                    TechnitiumProvider.DNS_PROVISION_CATALOG_UNAVAILABLE.equals(missing.getMessage()));
            check("F-03", "missing catalog has no create request", fake.count("/api/zones/create") == 0);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.catalogType = "Primary";
            final DnsProviderException wrongType = expectFailure(new ProvisionCall(fake, ReplyMode.SUCCESS));
            check("F-03", "wrong catalog type is classified",
                    TechnitiumProvider.DNS_PROVISION_CATALOG_UNAVAILABLE.equals(wrongType.getMessage()));
            check("F-03", "wrong catalog type has no create request", fake.count("/api/zones/create") == 0);
        }
    }

    private static void createFailuresAreClassifiedWithoutUnsafeCompensation() throws Exception {
        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.createRefused = true;
            final DnsProviderException refusal = expectFailure(new ProvisionCall(fake, ReplyMode.SUCCESS));
            check("F-04", "provider create refusal is classified",
                    TechnitiumProvider.DNS_PROVISION_CREATE_FAILED.equals(refusal.getMessage()));
            check("F-04", "refused create has no compensation", fake.count("/api/zones/delete") == 0);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.createTransport = true;
            final DnsProviderException refusal = expectFailure(new ProvisionCall(fake, ReplyMode.SUCCESS));
            check("F-04", "provider transport failure is classified",
                    TechnitiumProvider.DNS_PROVISION_TRANSPORT_FAILED.equals(refusal.getMessage()));
            check("F-04", "transport failure has no compensation", fake.count("/api/zones/delete") == 0);
        }
    }

    private static void catalogCreatesAndProvesEveryBoundary() throws Exception {
        try (FakeTechnitium fake = new FakeTechnitium()) {
            final ScriptedVerifier verifier = new ScriptedVerifier(fake, ReplyMode.SUCCESS);
            final String reference = new TechnitiumProvider(verifier.verifier()).provisionZone(
                    server(fake, catalogDetails(), AUTHORITIES), zone());
            final Request create = fake.single("/api/zones/create");
            check("F-04", "catalog create is Primary with the configured catalog",
                    "Primary".equals(create.form.get("type"))
                            && CATALOG.equals(create.form.get("catalog"))
                            && ZONE.equals(create.form.get("zone"))
                            && String.join(",", AUTHORITIES).equals(create.form.get("primaryNameServerAddresses")));
            check("F-04", "catalog membership readback occurred", fake.count("/api/zones/options/get") == 1);
            check("F-04", "ownership marker write and readback occurred",
                    fake.count("/api/zones/records/add") >= 3
                            && fake.count("/api/zones/records/get") >= 3
                            && reference.startsWith(OwnershipReference.PREFIX + ":" + OwnershipReference.VERSION + ":"));
            check("F-04", "every configured authority answered SOA and TXT",
                    verifier.resolved.equals(AUTHORITIES) && verifier.soaQueries == AUTHORITIES.size()
                            && verifier.txtQueries == AUTHORITIES.size());
        }
    }

    private static void catalogFailuresCompensateOnlyProvenCreates() throws Exception {
        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.membershipReadback = false;
            final DnsProviderException failure = expectFailure(new ProvisionCall(fake, ReplyMode.SUCCESS));
            check("F-05", "catalog membership failure is classified",
                    TechnitiumProvider.DNS_PROVISION_MEMBERSHIP_FAILED.equals(failure.getMessage()));
            check("F-05", "catalog membership failure compensates the proven create",
                    fake.count("/api/zones/delete") == 1);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.markerReadback = false;
            final DnsProviderException failure = expectFailure(new ProvisionCall(fake, ReplyMode.SUCCESS));
            check("F-05", "marker readback failure is classified",
                    TechnitiumProvider.DNS_PROVISION_OWNERSHIP_FAILED.equals(failure.getMessage()));
            check("F-05", "marker readback failure compensates the proven create",
                    fake.count("/api/zones/delete") == 1);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.markerWrite = false;
            final DnsProviderException failure = expectFailure(new ProvisionCall(fake, ReplyMode.SUCCESS));
            check("F-05", "marker write failure is classified",
                    TechnitiumProvider.DNS_PROVISION_OWNERSHIP_FAILED.equals(failure.getMessage()));
            check("F-05", "marker write failure compensates the proven create",
                    fake.count("/api/zones/delete") == 1);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            final DnsProviderException failure = expectFailure(new ProvisionCall(fake, ReplyMode.TIMEOUT));
            check("F-05", "authority timeout is classified",
                    TechnitiumProvider.DNS_PROVISION_AUTHORITY_FAILED.equals(failure.getMessage()));
            check("F-05", "authority timeout compensates the proven create",
                    fake.count("/api/zones/delete") == 1);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            final DnsProviderException failure = expectFailure(new ProvisionCall(fake, ReplyMode.MISMATCH));
            check("F-05", "authority mismatch is classified",
                    TechnitiumProvider.DNS_PROVISION_AUTHORITY_FAILED.equals(failure.getMessage()));
            check("F-05", "authority mismatch compensates the proven create",
                    fake.count("/api/zones/delete") == 1);
        }
    }

    private static void noAdoptionOrCompensationForExistingOrMismatchedCreate() throws Exception {
        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.existingZone = ZONE;
            final DnsProviderException failure = expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider(fake, ReplyMode.SUCCESS).provisionZone(server(fake, primaryDetails(), AUTHORITIES), zone());
                }
            });
            check("F-06", "existing zone is classified as create failure",
                    TechnitiumProvider.DNS_PROVISION_CREATE_FAILED.equals(failure.getMessage()));
            check("F-06", "existing zone is neither adopted nor compensated",
                    fake.count("/api/zones/create") == 0 && fake.count("/api/zones/delete") == 0);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.createResponseDomain = "another.example.internal";
            final DnsProviderException failure = expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider(fake, ReplyMode.SUCCESS).provisionZone(server(fake, primaryDetails(), AUTHORITIES), zone());
                }
            });
            check("F-06", "mismatched create response is classified",
                    TechnitiumProvider.DNS_PROVISION_CREATE_FAILED.equals(failure.getMessage()));
            check("F-06", "mismatched create response is never compensated",
                    fake.count("/api/zones/create") == 1 && fake.count("/api/zones/delete") == 0);
        }
    }

    private static void primaryHasNoCatalogOrAuthorityClaim() throws Exception {
        try (FakeTechnitium fake = new FakeTechnitium()) {
            final ScriptedVerifier verifier = new ScriptedVerifier(fake, ReplyMode.SUCCESS);
            new TechnitiumProvider(verifier.verifier()).provisionZone(server(fake, primaryDetails(), AUTHORITIES), zone());
            final Request create = fake.single("/api/zones/create");
            check("F-07", "primary has no catalog parameter", !create.form.containsKey("catalog"));
            check("F-07", "primary makes no catalog or authority verification request",
                    fake.count("/api/zones/options/get") == 0 && verifier.soaQueries == 0 && verifier.txtQueries == 0);
        }
    }

    private static void importedZonesKeepNullExternalReferenceSemantics() {
        final ZoneIdentity identity = new ZoneIdentity("00000000-0000-4000-8000-000000000001", 42L, ZONE, "Public", "PRIMARY");
        check("F-08", "existing=true remains an imported null-reference ownership state",
                ZoneOwnership.evaluate(null, Collections.<String>emptyList(), identity).status()
                        == OwnershipStatus.IMPORTED);
    }

    private static void releaseMarkersRequireProofAndEmptyReadback() throws Exception {
        final OwnershipReference current = ZoneOwnership.newReference(new SecureRandom());
        final OwnershipReference stale = ZoneOwnership.newReference(new SecureRandom());
        final String currentMarker = marker(current);
        final String staleMarker = marker(stale);

        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.markerValues.add(currentMarker);
            fake.markerValues.add(staleMarker);
            fake.marker = currentMarker;
            provider(fake, ReplyMode.SUCCESS).removeOwnershipMarkersForRelease(
                    server(fake, primaryDetails(), AUTHORITIES), ownedZone(current), releaseJournal(current));
            final List<String> deleted = deletedMarkerValues(fake);
            check("F-11", "release deletes every exact current and stale marker value",
                    deleted.equals(Arrays.asList(currentMarker, staleMarker)));
            check("F-11", "release proves the reserved name is empty",
                    fake.markerValues.isEmpty());
        }

        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.markerValues.add(currentMarker);
            fake.marker = currentMarker;
            final DnsProviderException failure = expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider(fake, ReplyMode.SUCCESS).removeOwnershipMarkersForRelease(
                            server(fake, primaryDetails(), AUTHORITIES), zone(), releaseJournal(current));
                }
            });
            check("F-11", "unbound journal refuses before marker delete",
                    failure.getMessage().contains("release journal") && fake.count("/api/zones/records/delete") == 0);
        }

        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.markerValues.add(currentMarker);
            fake.marker = currentMarker;
            final DnsProviderException failure = expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider(fake, ReplyMode.SUCCESS).removeOwnershipMarkersForRelease(
                            server(fake, primaryDetails(), AUTHORITIES),
                            new DnsZone(7L, "00000000-0000-4000-8000-000000000002", 42L, ZONE,
                                    DnsZone.ZoneType.Public, "technitium-owner:v2:bad:reference", null),
                            releaseJournalFor("technitium-owner:v2:bad:reference"));
                }
            });
            check("F-11", "malformed ownership refuses before marker delete",
                    failure.getMessage().contains("release journal") && fake.count("/api/zones/records/delete") == 0);
        }

        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.markerValues.add(currentMarker);
            fake.markerValues.add(staleMarker);
            fake.marker = currentMarker;
            fake.failAfterFirstMarkerDelete = true;
            final DnsProviderException failure = expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider(fake, ReplyMode.SUCCESS).removeOwnershipMarkersForRelease(
                            server(fake, primaryDetails(), AUTHORITIES), ownedZone(current), releaseJournal(current));
                }
            });
            check("F-11", "failure after one exact delete fails closed",
                    failure.getMessage().contains("ownership marker removal")
                            && fake.markerValues.equals(Collections.singletonList(staleMarker)));
            fake.failAfterFirstMarkerDelete = false;
            final int deletesBeforeRetry = fake.count("/api/zones/records/delete");
            final DnsProviderException retryFailure = expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider(fake, ReplyMode.SUCCESS).removeOwnershipMarkersForRelease(
                            server(fake, primaryDetails(), AUTHORITIES), ownedZone(current), releaseJournal(current));
                }
            });
            check("F-11", "foreign-only residual requires operator repair and is not deleted",
                    retryFailure.getMessage().contains("ownership marker release")
                            && fake.count("/api/zones/records/delete") == deletesBeforeRetry
                            && fake.markerValues.equals(Collections.singletonList(staleMarker)));
        }

        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.markerValues.add(currentMarker);
            fake.marker = currentMarker;
            fake.markerDeleteFailure = true;
            final DnsProviderException failure = expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider(fake, ReplyMode.SUCCESS).removeOwnershipMarkersForRelease(
                            server(fake, primaryDetails(), AUTHORITIES), ownedZone(current), releaseJournal(current));
                }
            });
            check("F-11", "a failed exact delete fails closed",
                    failure.getMessage().contains("ownership marker removal") && !fake.markerValues.isEmpty());
        }

        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.markerValues.add(currentMarker);
            fake.marker = currentMarker;
            fake.retainMarkerAfterDelete = true;
            final DnsProviderException failure = expectFailure(new ThrowingCall() {
                @Override
                public void call() throws Exception {
                    provider(fake, ReplyMode.SUCCESS).removeOwnershipMarkersForRelease(
                            server(fake, primaryDetails(), AUTHORITIES), ownedZone(current), releaseJournal(current));
                }
            });
            check("F-11", "a non-empty marker read-back fails closed",
                    failure.getMessage().contains("not empty after release") && !fake.markerValues.isEmpty());
        }
    }

    private static void releaseRefusalStatesMakeNoMarkerDeletes() throws Exception {
        final OwnershipReference current = ZoneOwnership.newReference(new SecureRandom());
        final OwnershipReference other = ZoneOwnership.newReference(new SecureRandom());
        final String currentMarker = marker(current);
        final String otherMarker = marker(other);
        // First MAC character, not the last: the trailing base64url character carries padding bits,
        // so mutating it can read as MALFORMED rather than the INVALID_MAC this case names.
        final int macAt = currentMarker.indexOf("mac=") + "mac=".length();
        final String invalidMac = currentMarker.substring(0, macAt)
                + (currentMarker.charAt(macAt) == 'A' ? 'B' : 'A')
                + currentMarker.substring(macAt + 1);

        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.marker = null;
            provider(fake, ReplyMode.SUCCESS).removeOwnershipMarkersForRelease(
                    server(fake, primaryDetails(), AUTHORITIES), zoneWithReference(current.encode()),
                    releaseJournal(current));
            check("F-12", "identity-bound journal accepts an already-empty reserved name",
                    fake.count("/api/zones/records/delete") == 0);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            assertReleaseRefusal("legacy marker", fake, ZONE,
                    Collections.singletonList("owner=cloudstack;v=1"), false);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            assertReleaseRefusal("unknown marker version", fake, current.encode(),
                    Collections.singletonList("owner=cloudstack;v=9;kid=" + current.kid()
                            + ";mac=" + OwnershipReference.base64Url(ZoneOwnership.mac(current.key(),
                                    ZoneOwnership.canonicalPayload(new ZoneIdentity(
                                            "00000000-0000-4000-8000-000000000001", 42L, ZONE,
                                            "Public", "PRIMARY"))))), false);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            assertReleaseRefusal("key fingerprint mismatch", fake, current.encode(),
                    Collections.singletonList(otherMarker), false);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            assertReleaseRefusal("invalid marker MAC", fake, current.encode(),
                    Collections.singletonList(invalidMac), false);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            assertReleaseRefusal("valid plus malformed marker", fake, current.encode(),
                    Arrays.asList(currentMarker, "owner=cloudstack;v=2;kid=nope;mac=nope"), false);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            assertReleaseRefusal("valid plus legacy marker", fake, current.encode(),
                    Arrays.asList(currentMarker, "owner=cloudstack;v=1"), false);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            assertReleaseRefusal("valid plus unknown-version marker", fake, current.encode(),
                    Arrays.asList(currentMarker, "owner=cloudstack;v=9;kid=" + current.kid()
                            + ";mac=" + OwnershipReference.base64Url(current.key())), false);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            assertReleaseRefusal("valid plus invalid-MAC marker", fake, current.encode(),
                    Arrays.asList(currentMarker, invalidMac), false);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            assertReleaseRefusal("duplicate current marker", fake, current.encode(),
                    Arrays.asList(currentMarker, currentMarker), false);
        }
        try (FakeTechnitium fake = new FakeTechnitium()) {
            assertReleaseRefusal("unreachable marker endpoint", fake, current.encode(),
                    Collections.<String>emptyList(), true);
        }
    }

    private static void assertReleaseRefusal(final String label, final FakeTechnitium fake,
                                             final String externalReference, final List<String> values,
                                             final boolean transportFailure) throws Exception {
        fake.markerValues.addAll(values);
        fake.marker = values.isEmpty() ? null : values.get(0);
        fake.markerTransportFailure = transportFailure;
        final DnsProviderException failure = expectFailure(new ThrowingCall() {
            @Override
            public void call() throws Exception {
                provider(fake, ReplyMode.SUCCESS).removeOwnershipMarkersForRelease(
                        server(fake, primaryDetails(), AUTHORITIES), zoneWithReference(externalReference),
                        releaseJournalFor(externalReference));
            }
        });
        check("F-12", label + " refuses before any marker delete",
                failure != null && fake.count("/api/zones/records/delete") == 0);
    }

    private static List<String> deletedMarkerValues(final FakeTechnitium fake) {
        final List<String> values = new ArrayList<>();
        for (final Request request : fake.requests) {
            if (request.pathAndQuery.startsWith("/api/zones/records/delete")) {
                values.add(request.form.get("text"));
            }
        }
        return values;
    }

    private static String marker(final OwnershipReference reference) {
        return ZoneOwnership.marker(reference, new ZoneIdentity(
                "00000000-0000-4000-8000-000000000001", 42L, ZONE, "Public", "PRIMARY")).encode();
    }

    private static DnsZone zoneWithReference(final String externalReference) {
        return new DnsZone(7L, "00000000-0000-4000-8000-000000000002", 42L, ZONE,
                DnsZone.ZoneType.Public, externalReference, null);
    }

    private static DnsZone ownedZone(final OwnershipReference reference) {
        return zoneWithReference(reference.encode());
    }

    private static ReleasePendingReference releaseJournal(final OwnershipReference reference) {
        return ReleasePendingReference.createJournal(OwnershipStatus.VALID, ownershipIdentity(),
                reference.encode());
    }

    private static ReleasePendingReference releaseJournalFor(final String externalReference) {
        try {
            return ReleasePendingReference.createJournal(OwnershipStatus.VALID, ownershipIdentity(),
                    externalReference);
        } catch (IllegalArgumentException e) {
            return releaseJournal(ZoneOwnership.newReference(new SecureRandom()));
        }
    }

    private static ZoneIdentity ownershipIdentity() {
        return new ZoneIdentity("00000000-0000-4000-8000-000000000001", 42L, ZONE,
                "Public", "PRIMARY");
    }


    private static void tokensAndMarkersStayOutOfFailures() throws Exception {
        try (FakeTechnitium fake = new FakeTechnitium()) {
            fake.markerReadback = false;
            final java.io.PrintStream originalError = System.err;
            final ByteArrayOutputStream capturedError = new ByteArrayOutputStream();
            final DnsProviderException failure;
            Logger.clear();
            try {
                System.setErr(new java.io.PrintStream(capturedError, true, StandardCharsets.UTF_8.name()));
                failure = expectFailure(new ProvisionCall(fake, ReplyMode.SUCCESS));
            } finally {
                System.setErr(originalError);
            }
            final String marker = fake.marker;
            final String standardError = new String(capturedError.toByteArray(), StandardCharsets.UTF_8);
            boolean tokenOnlyInAuthorization = true;
            for (final Request request : fake.requests) {
                tokenOnlyInAuthorization &= ("Bearer " + API_TOKEN).equals(request.authorization)
                        && !request.pathAndQuery.contains(API_TOKEN) && !request.body.contains(API_TOKEN);
            }
            boolean loggerDisclosure = false;
            final String[] forbidden = {marker, API_TOKEN, ZONE, CATALOG, fake.url(),
                    "sensitive-response-body", "unexpected fake endpoint"};
            for (final Logger.Entry entry : Logger.entries()) {
                for (final String value : forbidden) {
                    loggerDisclosure |= value != null && (entry.template().contains(value)
                            || entry.rendered().contains(value));
                    for (final String argument : entry.arguments()) {
                        loggerDisclosure |= value != null && argument.contains(value);
                    }
                }
            }
            check("F-09", "API token appears only in the Authorization header", tokenOnlyInAuthorization);
            check("F-09", "tokens and ownership markers stay out of failures and standard error",
                    marker != null && TechnitiumProvider.DNS_PROVISION_OWNERSHIP_FAILED.equals(failure.getMessage())
                            && !failure.getMessage().contains(marker)
                            && !failure.getMessage().contains(API_TOKEN) && !standardError.contains(marker)
                            && !standardError.contains(API_TOKEN));
            check("F-09", "provisioning errors and logs disclose no sensitive values",
                    !Logger.entries().isEmpty() && !loggerDisclosure);
        }
    }

    private static TechnitiumProvider provider(final FakeTechnitium fake, final ReplyMode mode) {
        return new TechnitiumProvider(scriptedVerifier(fake, mode));
    }

    private static AuthoritativeDnsVerifier scriptedVerifier(final FakeTechnitium fake, final ReplyMode mode) {
        return new ScriptedVerifier(fake, mode).verifier();
    }

    private static DnsServer server(final FakeTechnitium fake, final Map<String, String> profile,
            final List<String> authorities) {
        return server(fake, profile, authorities, false);
    }

    private static DnsServer server(final FakeTechnitium fake, final Map<String, String> profile,
            final List<String> authorities, final boolean publicServer) {
        final Map<String, String> details = new LinkedHashMap<>(profile);
        details.put(TechnitiumProvider.DETAIL_ALLOW_INSECURE_HTTP, "true");
        return new DnsServer("test-server", fake.url(), API_TOKEN, "00000000-0000-4000-8000-000000000001", null, publicServer,
                authorities, details);
    }

    private static DnsZone zone() {
        return new DnsZone(7L, "00000000-0000-4000-8000-000000000002", 42L, ZONE, DnsZone.ZoneType.Public, null, null);
    }

    private static Map<String, String> catalogDetails() {
        return detail(TechnitiumProvisioningProfile.DETAIL_MODE, "catalog",
                TechnitiumProvisioningProfile.DETAIL_CATALOG_ZONE, CATALOG);
    }

    private static Map<String, String> primaryDetails() {
        return detail(TechnitiumProvisioningProfile.DETAIL_MODE, "primary");
    }

    private static Map<String, String> detail(final String... values) {
        final Map<String, String> result = new LinkedHashMap<>();
        for (int i = 0; i < values.length; i += 2) {
            result.put(values[i], values[i + 1]);
        }
        return result;
    }

    private static DnsProviderException expectFailure(final ThrowingCall call) throws Exception {
        try {
            call.call();
        } catch (final DnsProviderException e) {
            return e;
        }
        throw new AssertionError("expected DnsProviderException");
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

    private static void result() {
        System.out.println();
        System.out.println("passed: " + passed + "   failed: " + failed);
        if (failed > 0) {
            System.exit(1);
        }
    }

    private interface ThrowingCall {
        void call() throws Exception;
    }

    private static final class ProvisionCall implements ThrowingCall {
        private final FakeTechnitium fake;
        private final ReplyMode mode;

        ProvisionCall(final FakeTechnitium fake, final ReplyMode mode) {
            this.fake = fake;
            this.mode = mode;
        }

        @Override
        public void call() throws Exception {
            provider(fake, mode).provisionZone(server(fake, catalogDetails(), AUTHORITIES), zone());
        }
    }

    private enum ReplyMode { SUCCESS, TIMEOUT, MISMATCH }

    /** Deterministic resolver, UDP transport, and clock for provider-level authority tests. */
    private static final class ScriptedVerifier {
        private final FakeTechnitium fake;
        private final ReplyMode mode;
        private final ScriptedTime time = new ScriptedTime();
        private final List<String> resolved = new ArrayList<>();
        private int soaQueries;
        private int txtQueries;

        ScriptedVerifier(final FakeTechnitium fake, final ReplyMode mode) {
            this.fake = fake;
            this.mode = mode;
        }

        AuthoritativeDnsVerifier verifier() {
            return new AuthoritativeDnsVerifier(new AuthoritativeDnsVerifier.AuthorityResolver() {
                @Override
                public InetSocketAddress resolve(final String authority, final int timeoutMillis) {
                    resolved.add(authority);
                    return new InetSocketAddress("127.0.0.1", 5300 + resolved.size());
                }
            }, new AuthoritativeDnsVerifier.UdpTransport() {
                @Override
                public byte[] exchange(final InetSocketAddress authority, final byte[] query, final int timeoutMillis)
                        throws IOException {
                    final int type = unsignedShort(query, query.length - 4);
                    if (type == 6) {
                        soaQueries++;
                    } else if (type == 16) {
                        txtQueries++;
                    }
                    if (mode == ReplyMode.TIMEOUT) {
                        time.advance(timeoutMillis);
                        throw new SocketTimeoutException("test timeout");
                    }
                    final String marker = mode == ReplyMode.MISMATCH ? "mismatch" : fake.marker;
                    return dnsReply(query, type, marker);
                }
            }, time);
        }
    }

    private static final class ScriptedTime implements AuthoritativeDnsVerifier.TimeSource {
        private long now;
        @Override
        public long currentTimeMillis() { return now; }
        @Override
        public void sleep(final long millis) { now += millis; }
        void advance(final long millis) { now += millis; }
    }

    /** Loopback fake covering the provider's provisioning endpoints and request capture. */
    private static final class FakeTechnitium implements AutoCloseable, HttpHandler {
        private final HttpServer http;
        private final List<Request> requests = new ArrayList<>();
        private boolean catalogPresent = true;
        private String catalogType = "Catalog";
        private boolean membershipReadback = true;
        private boolean markerReadback = true;
        private boolean markerWrite = true;
        private boolean markerDeleteFailure;
        private boolean failAfterFirstMarkerDelete;
        private int markerDeleteCount;
        private boolean retainMarkerAfterDelete;
        private boolean markerTransportFailure;
        private final List<String> markerValues = new ArrayList<>();
        private boolean createRefused;
        private boolean createTransport;
        private String existingZone;
        private String createResponseDomain;
        private String createdCatalog;
        private String marker;
        private final List<String> apexNs = new ArrayList<>();

        FakeTechnitium() throws IOException {
            http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            http.createContext("/api", this);
            http.start();
        }

        String url() {
            return "http://127.0.0.1:" + http.getAddress().getPort();
        }

        @Override
        public void handle(final HttpExchange exchange) throws IOException {
            final String path = exchange.getRequestURI().getPath();
            final String query = exchange.getRequestURI().getRawQuery();
            final String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            final Map<String, String> form = parseForm("POST".equals(exchange.getRequestMethod()) ? body : query);
            final Request request = new Request(path + (query == null ? "" : "?" + query), body,
                    exchange.getRequestHeaders().getFirst("Authorization"), form);
            requests.add(request);
            if (createTransport && "/api/zones/create".equals(path)) {
                exchange.close();
                return;
            }
            if (markerTransportFailure && "/api/zones/records/get".equals(path)) {
                exchange.close();
                return;
            }
            final String response = response(path, form);
            final byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        }

        private String response(final String path, final Map<String, String> form) {
            if ("/api/zones/list".equals(path)) {
                return zonesJson();
            }
            if ("/api/zones/create".equals(path)) {
                createdCatalog = form.get("catalog");
                if (createRefused) {
                    return "{\"status\":\"error\",\"errorMessage\":\"synthetic-response-body\"}";
                }
                return ok("{\"domain\":\"" + escaped(createResponseDomain == null
                        ? form.get("zone") : createResponseDomain) + "\"}");
            }
            if ("/api/zones/options/get".equals(path)) {
                return ok("{\"catalog\":\"" + escaped(membershipReadback ? createdCatalog : "") + "\"}");
            }
            if ("/api/zones/options/set".equals(path)) {
                return ok("{}");
            }
            if ("/api/zones/records/add".equals(path)) {
                if ("TXT".equals(form.get("type"))) {
                    if (!markerWrite) {
                        return "{\"status\":\"error\",\"errorMessage\":\"synthetic-response-body\"}";
                    }
                    marker = form.get("text");
                    markerValues.add(marker);
                }
                if ("NS".equals(form.get("type"))) {
                    apexNs.add(form.get("nameServer"));
                }
                return ok("{}");
            }
            if ("/api/zones/records/get".equals(path)) {
                return recordsJson(form);
            }
            if ("/api/zones/records/delete".equals(path)) {
                markerDeleteCount++;
                if (markerDeleteFailure || (failAfterFirstMarkerDelete && markerDeleteCount > 1)) {
                    return "{\"status\":\"error\",\"errorMessage\":\"synthetic-delete-failure\"}";
                }
                if (!retainMarkerAfterDelete) {
                    markerValues.remove(form.get("text"));
                    marker = markerValues.isEmpty() ? null : markerValues.get(markerValues.size() - 1);
                }
                return ok("{}");
            }
            if ("/api/zones/delete".equals(path)) {
                return ok("{}");
            }
            return "{\"status\":\"error\",\"errorMessage\":\"unexpected fake endpoint\"}";
        }

        private String zonesJson() {
            final List<String> zones = new ArrayList<>();
            if (catalogPresent) {
                zones.add("{\"name\":\"" + CATALOG + "\",\"type\":\"" + catalogType + "\"}");
            }
            if (existingZone != null) {
                zones.add("{\"name\":\"" + escaped(existingZone) + "\",\"type\":\"Primary\"}");
            }
            return ok("{\"zones\":[" + String.join(",", zones) + "]}");
        }

        private String recordsJson(final Map<String, String> form) {
            final List<String> records = new ArrayList<>();
            if ("NS".equals(form.get("type"))) {
                for (final String ns : apexNs) {
                    records.add("{\"type\":\"NS\",\"rData\":{\"nameServer\":\"" + escaped(ns) + "\"}}");
                }
            }
            if ("TXT".equals(form.get("type")) && markerReadback) {
                for (final String value : markerValues) {
                    records.add("{\"type\":\"TXT\",\"rData\":{\"text\":\""
                            + escaped(value) + "\"}}");
                }
            }
            return ok("{\"records\":[" + String.join(",", records) + "]}");
        }

        int count(final String path) {
            int count = 0;
            for (final Request request : requests) {
                if (request.pathAndQuery.startsWith(path)) { count++; }
            }
            return count;
        }

        Request single(final String path) {
            for (final Request request : requests) {
                if (request.pathAndQuery.startsWith(path)) { return request; }
            }
            throw new AssertionError("missing request " + path);
        }

        @Override
        public void close() {
            http.stop(0);
        }
    }

    private static final class Request {
        private final String pathAndQuery;
        private final String body;
        private final String authorization;
        private final Map<String, String> form;

        Request(final String pathAndQuery, final String body, final String authorization,
                final Map<String, String> form) {
            this.pathAndQuery = pathAndQuery;
            this.body = body;
            this.authorization = authorization;
            this.form = form;
        }
    }

    private static Map<String, String> parseForm(final String encoded) {
        final Map<String, String> form = new LinkedHashMap<>();
        if (encoded == null || encoded.isEmpty()) { return form; }
        for (final String pair : encoded.split("&")) {
            final int separator = pair.indexOf('=');
            final String key = separator < 0 ? pair : pair.substring(0, separator);
            final String value = separator < 0 ? "" : pair.substring(separator + 1);
            form.put(decode(key), decode(value));
        }
        return form;
    }

    private static String decode(final String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }

    private static String ok(final String response) {
        return "{\"status\":\"ok\",\"response\":" + response + "}";
    }

    private static String escaped(final String value) {
        return value == null ? "" : value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static int unsignedShort(final byte[] bytes, final int offset) {
        return ((bytes[offset] & 0xff) << 8) | (bytes[offset + 1] & 0xff);
    }

    private static byte[] dnsReply(final byte[] query, final int type, final String marker) {
        final ByteArrayOutputStream response = new ByteArrayOutputStream();
        response.write(query, 0, 2);
        writeUnsignedShort(response, 0x8400);
        writeUnsignedShort(response, 1);
        writeUnsignedShort(response, 1);
        writeUnsignedShort(response, 0);
        writeUnsignedShort(response, 0);
        response.write(query, 12, query.length - 12);
        writeUnsignedShort(response, 0xc00c);
        writeUnsignedShort(response, type);
        writeUnsignedShort(response, 1);
        response.write(new byte[] {0, 0, 0, 0}, 0, 4);
        if (type == 6) {
            writeUnsignedShort(response, 24);
            response.write(new byte[] {(byte) 0xc0, 0x0c, (byte) 0xc0, 0x0c}, 0, 4);
            response.write(new byte[20], 0, 20);
        } else {
            final byte[] text = marker == null ? new byte[0] : marker.getBytes(StandardCharsets.US_ASCII);
            writeUnsignedShort(response, text.length + 1);
            response.write(text.length);
            response.write(text, 0, text.length);
        }
        return response.toByteArray();
    }

    private static void writeUnsignedShort(final ByteArrayOutputStream output, final int value) {
        output.write((value >>> 8) & 0xff);
        output.write(value & 0xff);
    }
}
