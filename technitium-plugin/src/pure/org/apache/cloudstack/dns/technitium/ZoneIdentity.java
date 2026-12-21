/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Everything a marker is bound to, validated and canonicalised once.
 *
 * <p>Six fields, and every one of them matters:
 *
 * <h2>No installation identifier — deliberately</h2>
 *
 * <p>An earlier revision bound a CloudStack installation UUID. It was removed because it cannot
 * do the job: a value stored in the database is copied <b>with</b> the database, so it gives a
 * clone no less authority than the clone already has. Any identifier inside the database is
 * useless against a database copy; the copy is indistinguishable from the original by
 * construction.
 *
 * <p>Independent installations already diverge without it: the {@code dns_server} UUID is random
 * per registration and the per-zone ownership key is random per zone, so one installation cannot
 * verify another's markers.
 *
 * <p>Clone protection is an <b>operational isolation</b> control — block egress to the production
 * DNS server, disable the copied rows, rotate the copied tokens, register a nonproduction server
 * — not a marker property.
 *
 * <ul>
 *   <li><b>server</b> — the {@code dns_server} row, so a marker cannot move between servers.</li>
 *   <li><b>account</b> — the owning account, so a marker cannot move between tenants.</li>
 *   <li><b>zone</b> — canonical zone name, so a marker cannot move between zones.</li>
 *   <li><b>cloudstack type</b> — {@code PUBLIC} or {@code PRIVATE}, the actual
 *       {@code DnsZone.ZoneType} values CloudStack passes us.</li>
 *   <li><b>provider kind</b> — the Technitium zone kind ({@code PRIMARY} today). Binding both
 *       stops a zone silently changing class between a CloudStack row and the DNS object.</li>
 * </ul>
 *
 * <p>The earlier version of this design bound only the provider kind and used a value
 * ({@code NATIVE}) that CloudStack never passes. That is the sort of mismatch that tests
 * happily confirm and production never exercises, so both are bound and both are tested.
 */
public final class ZoneIdentity {

    private static final Pattern UUID_PATTERN =
            Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");

    private static final Pattern CLOUDSTACK_TYPE = Pattern.compile("^(PUBLIC|PRIVATE)$");

    private static final Pattern PROVIDER_KIND = Pattern.compile("^(PRIMARY|SECONDARY)$");

    private final String serverUuid;
    private final long accountId;
    private final String zoneName;
    private final String cloudstackZoneType;
    private final String providerZoneKind;

    public ZoneIdentity(final String serverUuid, final long accountId,
                        final String zoneName, final String cloudstackZoneType, final String providerZoneKind) {
        this.serverUuid = requireUuid(serverUuid, "server uuid");
        if (accountId <= 0) {
            throw new IllegalArgumentException("account id must be positive");
        }
        this.accountId = accountId;
        this.zoneName = ZoneOwnership.canonicalZone(zoneName);
        this.cloudstackZoneType = requireMatch(cloudstackZoneType, CLOUDSTACK_TYPE,
                "cloudstack zone type must be PUBLIC or PRIVATE");
        this.providerZoneKind = requireMatch(providerZoneKind, PROVIDER_KIND,
                "provider zone kind must be PRIMARY or SECONDARY");
    }

    public String serverUuid() {
        return serverUuid;
    }

    public long accountId() {
        return accountId;
    }

    public String zoneName() {
        return zoneName;
    }

    public String cloudstackZoneType() {
        return cloudstackZoneType;
    }

    public String providerZoneKind() {
        return providerZoneKind;
    }

    private static String requireUuid(final String value, final String what) {
        if (value == null) {
            throw new IllegalArgumentException(what + " is absent");
        }
        final String normalised = value.trim().toLowerCase(Locale.ROOT);
        if (!UUID_PATTERN.matcher(normalised).matches()) {
            throw new IllegalArgumentException(what + " is not a canonical UUID");
        }
        return normalised;
    }

    private static String requireMatch(final String value, final Pattern pattern, final String message) {
        if (value == null) {
            throw new IllegalArgumentException(message);
        }
        final String normalised = value.trim().toUpperCase(Locale.ROOT);
        if (!pattern.matcher(normalised).matches()) {
            throw new IllegalArgumentException(message);
        }
        return normalised;
    }
}
