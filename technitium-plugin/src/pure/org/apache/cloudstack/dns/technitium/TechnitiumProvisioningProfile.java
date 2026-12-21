/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strict, CloudStack-free provisioning settings for one Technitium DNS server.
 *
 * <p>The profile deliberately has no compatibility aliases. A caller must select one of the
 * documented modes before any remote action can occur. In particular, the historic
 * {@code catalog_zone} detail is not an input to this parser: silently interpreting it as a
 * catalog profile would make a previously ordinary primary server highly available without an
 * administrator choosing the verification rule that makes that safe.
 */
public final class TechnitiumProvisioningProfile {

    public static final String DETAIL_MODE = "technitium.provisioning.mode";
    public static final String DETAIL_CATALOG_ZONE = "technitium.catalog.zone";
    public static final String DETAIL_REPLICATION_VERIFY = "technitium.replication.verify";
    public static final String DETAIL_REPLICATION_TIMEOUT_SECONDS =
            "technitium.replication.timeout.seconds";

    public static final int DEFAULT_REPLICATION_TIMEOUT_SECONDS = 45;
    public static final int MIN_REPLICATION_TIMEOUT_SECONDS = 1;
    public static final int MAX_REPLICATION_TIMEOUT_SECONDS = 120;
    /** Bounded to match direct-authority verification before any provider request occurs. */
    public static final int MAX_AUTHORITIES = 64;

    private static final Set<String> ALLOWED_DETAILS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(DETAIL_MODE, DETAIL_CATALOG_ZONE,
                    DETAIL_REPLICATION_VERIFY, DETAIL_REPLICATION_TIMEOUT_SECONDS)));
    private static final Pattern FQDN_LABEL = Pattern.compile(
            "[a-z0-9](?:[a-z0-9-]*[a-z0-9])?");

    /** The only permitted provisioning paths. */
    public enum Mode {
        PRIMARY("primary"),
        CATALOG("catalog"),
        IMPORT_ONLY("import-only");

        private final String value;

        Mode(final String value) {
            this.value = value;
        }

        public String value() {
            return value;
        }

        private static Mode parse(final String value) {
            for (final Mode candidate : values()) {
                if (candidate.value.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("technitium provisioning mode is invalid");
        }
    }

    /** Replication evidence required before a catalog-created zone may be reported successful. */
    public enum ReplicationVerification {
        NONE("none"),
        ALL_NAMESERVERS("all-nameservers");

        private final String value;

        ReplicationVerification(final String value) {
            this.value = value;
        }

        public String value() {
            return value;
        }

        private static ReplicationVerification parse(final String value) {
            for (final ReplicationVerification candidate : values()) {
                if (candidate.value.equals(value)) {
                    return candidate;
                }
            }
            throw new IllegalArgumentException("technitium replication verification is invalid");
        }
    }

    private final Mode mode;
    private final String catalogZone;
    private final List<String> authorities;
    private final ReplicationVerification replicationVerification;
    private final int replicationTimeoutSeconds;

    private TechnitiumProvisioningProfile(final Mode mode, final String catalogZone,
            final List<String> authorities, final ReplicationVerification replicationVerification,
            final int replicationTimeoutSeconds) {
        this.mode = mode;
        this.catalogZone = catalogZone;
        this.authorities = Collections.unmodifiableList(new ArrayList<>(authorities));
        this.replicationVerification = replicationVerification;
        this.replicationTimeoutSeconds = replicationTimeoutSeconds;
    }

    /**
     * Parse only the provisioning-profile detail namespace.
     *
     * <p>Values are deliberately not trimmed, lower-cased, or otherwise repaired. A profile
     * controls whether new zones can be created, so accepting a near miss here would turn a typo
     * into a different provisioning path.
     *
     * @param details only the four namespaced profile details, or an empty map when none exist
     * @param nameServers the configured {@code dns_server.name_servers} values, one FQDN each
     * @throws IllegalArgumentException if a value is absent where required or is not canonical
     */
    public static TechnitiumProvisioningProfile parse(final Map<String, String> details,
            final List<String> nameServers) {
        if (details == null) {
            throw new IllegalArgumentException("technitium provisioning details are absent");
        }
        for (final String key : details.keySet()) {
            if (!ALLOWED_DETAILS.contains(key)) {
                throw new IllegalArgumentException("unknown technitium provisioning detail");
            }
        }

        final String modeValue = valueOrDefault(details, DETAIL_MODE, Mode.IMPORT_ONLY.value());
        final Mode mode = Mode.parse(modeValue);

        switch (mode) {
            case CATALOG:
                final ReplicationVerification catalogVerification = ReplicationVerification.parse(valueOrDefault(details,
                        DETAIL_REPLICATION_VERIFY, ReplicationVerification.ALL_NAMESERVERS.value()));
                final String catalog = requiredValue(details, DETAIL_CATALOG_ZONE);
                final String canonicalCatalog = canonicalFqdn(catalog, "catalog zone");
                if (!catalog.equals(canonicalCatalog)) {
                    throw new IllegalArgumentException("technitium catalog zone must be canonical lower-case FQDN");
                }
                if (catalogVerification != ReplicationVerification.ALL_NAMESERVERS) {
                    throw new IllegalArgumentException("catalog provisioning requires all-nameservers verification");
                }
                final int timeout = details.containsKey(DETAIL_REPLICATION_TIMEOUT_SECONDS)
                        ? timeoutSeconds(requiredValue(details, DETAIL_REPLICATION_TIMEOUT_SECONDS))
                        : DEFAULT_REPLICATION_TIMEOUT_SECONDS;
                return new TechnitiumProvisioningProfile(mode, canonicalCatalog,
                        canonicalAuthorities(nameServers), catalogVerification, timeout);
            case PRIMARY:
            case IMPORT_ONLY:
                final ReplicationVerification nonCatalogVerification = ReplicationVerification.parse(
                        valueOrDefault(details, DETAIL_REPLICATION_VERIFY,
                                ReplicationVerification.NONE.value()));
                rejectPresent(details, DETAIL_CATALOG_ZONE, mode);
                rejectPresent(details, DETAIL_REPLICATION_TIMEOUT_SECONDS, mode);
                if (nonCatalogVerification != ReplicationVerification.NONE) {
                    throw new IllegalArgumentException("technitium provisioning mode does not permit replication verification");
                }
                return new TechnitiumProvisioningProfile(mode, null, Collections.<String>emptyList(),
                        nonCatalogVerification, 0);
            default:
                throw new IllegalStateException("unhandled technitium provisioning mode");
        }
    }

    public Mode mode() {
        return mode;
    }

    /** Catalog FQDN for catalog mode, otherwise {@code null}. */
    public String catalogZone() {
        return catalogZone;
    }

    /** Immutable, canonical configured authorities for catalog verification. */
    public List<String> authorities() {
        return authorities;
    }

    public ReplicationVerification replicationVerification() {
        return replicationVerification;
    }

    /** Catalog verification deadline in seconds, or zero when replication is disabled. */
    public int replicationTimeoutSeconds() {
        return replicationTimeoutSeconds;
    }

    private static String valueOrDefault(final Map<String, String> details, final String key,
            final String defaultValue) {
        if (!details.containsKey(key)) {
            return defaultValue;
        }
        return requiredValue(details, key);
    }

    private static String requiredValue(final Map<String, String> details, final String key) {
        final String value = details.get(key);
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException("technitium provisioning detail is empty");
        }
        return value;
    }

    private static void rejectPresent(final Map<String, String> details, final String key,
            final Mode mode) {
        if (details.containsKey(key)) {
            throw new IllegalArgumentException("technitium provisioning detail is incompatible with "
                    + mode.value());
        }
    }

    private static int timeoutSeconds(final String value) {
        if (!value.matches("[1-9][0-9]*")) {
            throw new IllegalArgumentException("technitium replication timeout is invalid");
        }
        final int timeout;
        try {
            timeout = Integer.parseInt(value);
        } catch (final NumberFormatException e) {
            throw new IllegalArgumentException("technitium replication timeout is invalid");
        }
        if (timeout < MIN_REPLICATION_TIMEOUT_SECONDS
                || timeout > MAX_REPLICATION_TIMEOUT_SECONDS) {
            throw new IllegalArgumentException("technitium replication timeout is outside 1..120 seconds");
        }
        return timeout;
    }

    private static List<String> canonicalAuthorities(final List<String> nameServers) {
        if (nameServers == null) {
            throw new IllegalArgumentException("catalog provisioning requires configured authorities");
        }
        if (nameServers.size() > MAX_AUTHORITIES) {
            throw new IllegalArgumentException("catalog provisioning has too many authoritative nameservers");
        }
        final List<String> authorities = new ArrayList<>();
        final Set<String> seen = new HashSet<>();
        for (final String authority : nameServers) {
            if (isIpLiteral(authority)) {
                throw new IllegalArgumentException("authoritative nameserver must be a canonical FQDN, not an IP literal");
            }
            final String canonical = canonicalFqdn(authority, "authoritative nameserver");
            if (!authority.equals(canonical)) {
                throw new IllegalArgumentException("authoritative nameserver must be canonical lower-case FQDN");
            }
            if (!seen.add(canonical)) {
                throw new IllegalArgumentException("catalog provisioning has duplicate authoritative nameserver");
            }
            authorities.add(canonical);
        }
        if (authorities.size() < 2) {
            throw new IllegalArgumentException("catalog provisioning requires at least two authoritative nameservers");
        }
        return authorities;
    }

    private static boolean isIpLiteral(final String value) {
        return value != null && (value.indexOf(':') >= 0 || isIpv4Literal(value));
    }

    private static boolean isIpv4Literal(final String value) {
        final String[] octets = value.split("\\.", -1);
        if (octets.length != 4) {
            return false;
        }
        for (final String octet : octets) {
            if (octet.isEmpty()) {
                return false;
            }
            int number = 0;
            for (int i = 0; i < octet.length(); i++) {
                final char character = octet.charAt(i);
                if (character < '0' || character > '9') {
                    return false;
                }
                number = number * 10 + character - '0';
                if (number > 255) {
                    return false;
                }
            }
        }
        return true;
    }

    private static String canonicalFqdn(final String value, final String description) {
        if (value == null || value.isEmpty() || value.length() > 253 || value.indexOf('.') <= 0) {
            throw new IllegalArgumentException(description + " is invalid");
        }
        final String[] labels = value.split("\\.", -1);
        for (final String label : labels) {
            if (label.length() > 63 || !FQDN_LABEL.matcher(label).matches()) {
                throw new IllegalArgumentException(description + " is invalid");
            }
        }
        return value;
    }
}
