/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Plain-Java parser suite for the provisioning profile. */
public final class TechnitiumProvisioningProfileTest {

    private static final List<String> AUTHORITIES = Arrays.asList("ns1.example.internal", "ns2.example.internal");

    private static int passed;
    private static int failed;

    public static void main(final String[] args) {
        defaultsToImportOnly();
        parsesCatalogWithSafeDefaults();
        parsesPrimaryOnlyWithNone();
        rejectsUnknownAndMalformedValues();
        rejectsIncompatibleCombinations();
        rejectsUnsafeAuthorities();
        preservesImmutability();
        result();
    }

    private static void defaultsToImportOnly() {
        final TechnitiumProvisioningProfile profile = TechnitiumProvisioningProfile.parse(
                Collections.<String, String>emptyMap(), Collections.<String>emptyList());
        check("P-01", "absent mode defaults to import-only",
                profile.mode() == TechnitiumProvisioningProfile.Mode.IMPORT_ONLY);
        check("P-01", "import-only has no replication verification",
                profile.replicationVerification() == TechnitiumProvisioningProfile.ReplicationVerification.NONE
                        && profile.replicationTimeoutSeconds() == 0 && profile.catalogZone() == null);
    }

    private static void parsesCatalogWithSafeDefaults() {
        final Map<String, String> details = details("technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal");
        final TechnitiumProvisioningProfile profile = TechnitiumProvisioningProfile.parse(details, AUTHORITIES);
        check("P-02", "catalog defaults verification to all-nameservers",
                profile.replicationVerification()
                        == TechnitiumProvisioningProfile.ReplicationVerification.ALL_NAMESERVERS);
        check("P-02", "catalog defaults timeout to 45 seconds",
                profile.replicationTimeoutSeconds()
                        == TechnitiumProvisioningProfile.DEFAULT_REPLICATION_TIMEOUT_SECONDS);
        check("P-02", "catalog retains canonical zone and authorities",
                "catalog.example.internal".equals(profile.catalogZone())
                        && profile.authorities().equals(AUTHORITIES));

        final TechnitiumProvisioningProfile bounded = TechnitiumProvisioningProfile.parse(details(
                "technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal",
                "technitium.replication.verify", "all-nameservers",
                "technitium.replication.timeout.seconds", "120"), AUTHORITIES);
        check("P-02", "catalog accepts explicit maximum timeout", bounded.replicationTimeoutSeconds() == 120);
    }

    private static void parsesPrimaryOnlyWithNone() {
        final TechnitiumProvisioningProfile profile = TechnitiumProvisioningProfile.parse(details(
                "technitium.provisioning.mode", "primary",
                "technitium.replication.verify", "none"), Collections.<String>emptyList());
        check("P-03", "primary is not represented as an HA profile",
                profile.mode() == TechnitiumProvisioningProfile.Mode.PRIMARY
                        && profile.authorities().isEmpty()
                        && profile.replicationVerification()
                                == TechnitiumProvisioningProfile.ReplicationVerification.NONE);
    }

    private static void rejectsUnknownAndMalformedValues() {
        rejects("P-04", "unknown detail key", details("other", "value"), AUTHORITIES);
        rejects("P-04", "unknown mode", details("technitium.provisioning.mode", "secondary"), AUTHORITIES);
        rejects("P-04", "mode is case sensitive", details("technitium.provisioning.mode", "Catalog"), AUTHORITIES);
        rejects("P-04", "mode is not trimmed", details("technitium.provisioning.mode", " catalog"), AUTHORITIES);
        rejects("P-04", "unknown verification", details("technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal",
                "technitium.replication.verify", "quorum"), AUTHORITIES);
        rejects("P-04", "catalog zone must be lower-case and dotless", details(
                "technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "Catalog.example.internal"), AUTHORITIES);
        rejects("P-04", "catalog zone must be an FQDN", details(
                "technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog"), AUTHORITIES);
        rejects("P-04", "timeout rejects leading zero", details("technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal",
                "technitium.replication.timeout.seconds", "045"), AUTHORITIES);
        rejects("P-04", "timeout rejects zero", details("technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal",
                "technitium.replication.timeout.seconds", "0"), AUTHORITIES);
        rejects("P-04", "timeout rejects values above 120", details("technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal",
                "technitium.replication.timeout.seconds", "121"), AUTHORITIES);
    }

    private static void rejectsIncompatibleCombinations() {
        rejects("P-05", "catalog requires a catalog zone", details(
                "technitium.provisioning.mode", "catalog"), AUTHORITIES);
        rejects("P-05", "catalog rejects verify none", details("technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal",
                "technitium.replication.verify", "none"), AUTHORITIES);
        rejects("P-05", "primary rejects catalog setting", details("technitium.provisioning.mode", "primary",
                "technitium.catalog.zone", "catalog.example.internal"), AUTHORITIES);
        rejects("P-05", "primary rejects replication timeout", details(
                "technitium.provisioning.mode", "primary",
                "technitium.replication.timeout.seconds", "45"), AUTHORITIES);
        rejects("P-05", "import-only rejects catalog setting", details(
                "technitium.catalog.zone", "catalog.example.internal"), AUTHORITIES);
        rejects("P-05", "import-only rejects all-nameservers", details(
                "technitium.replication.verify", "all-nameservers"), AUTHORITIES);
    }

    private static void rejectsUnsafeAuthorities() {
        rejects("P-06", "catalog requires two authorities", details(
                "technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal"),
                Collections.singletonList("ns1.example.internal"));
        rejects("P-06", "catalog rejects duplicated authority", details(
                "technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal"),
                Arrays.asList("ns1.example.internal", "ns1.example.internal"));
        rejects("P-06", "catalog rejects an IPv4 literal authority", details(
                "technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal"),
                Arrays.asList("192.0.2.1", "ns2.example.internal"));
        rejects("P-06", "catalog rejects an IPv6 literal authority", details(
                "technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal"),
                Arrays.asList("2001:db8::1", "ns2.example.internal"));
        rejects("P-06", "catalog rejects non-canonical authority", details(
                "technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal"),
                Arrays.asList("NS1.example.internal", "ns2.example.internal"));
        final List<String> tooManyAuthorities = new ArrayList<>(AUTHORITIES);
        while (tooManyAuthorities.size() <= TechnitiumProvisioningProfile.MAX_AUTHORITIES) {
            tooManyAuthorities.add("ns" + (tooManyAuthorities.size() + 1) + ".example.internal");
        }
        rejects("P-06", "catalog rejects more than the authority limit", details(
                "technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal"), tooManyAuthorities);
    }

    private static void preservesImmutability() {
        final List<String> mutable = new ArrayList<>(AUTHORITIES);
        final TechnitiumProvisioningProfile profile = TechnitiumProvisioningProfile.parse(details(
                "technitium.provisioning.mode", "catalog",
                "technitium.catalog.zone", "catalog.example.internal"), mutable);
        mutable.set(0, "changed.example.internal");
        check("P-07", "authorities are copied", "ns1.example.internal".equals(profile.authorities().get(0)));
        boolean immutable = false;
        try {
            profile.authorities().add("ns3.example.internal");
        } catch (final UnsupportedOperationException e) {
            immutable = true;
        }
        check("P-07", "authorities are immutable", immutable);
    }

    private static Map<String, String> details(final String... values) {
        final Map<String, String> details = new LinkedHashMap<>();
        for (int i = 0; i < values.length; i += 2) {
            details.put(values[i], values[i + 1]);
        }
        return details;
    }

    private static void rejects(final String id, final String description, final Map<String, String> details,
            final List<String> authorities) {
        boolean rejected = false;
        try {
            TechnitiumProvisioningProfile.parse(details, authorities);
        } catch (final IllegalArgumentException e) {
            rejected = true;
        }
        check(id, description, rejected);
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
}
