/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

package org.apache.cloudstack.dns;

/** Test-only DNS-zone value object. */
public final class DnsZone {
    public enum ZoneType { Public, Private }

    private final long id;
    private final String uuid;
    private final long accountId;
    private final String name;
    private final ZoneType type;
    private final String externalReference;
    private final String description;

    public DnsZone(final long id, final String uuid, final long accountId, final String name,
            final ZoneType type, final String externalReference, final String description) {
        this.id = id;
        this.uuid = uuid;
        this.accountId = accountId;
        this.name = name;
        this.type = type;
        this.externalReference = externalReference;
        this.description = description;
    }

    public long getId() { return id; }
    public String getUuid() { return uuid; }
    public long getAccountId() { return accountId; }
    public String getName() { return name; }
    public ZoneType getType() { return type; }
    public String getExternalReference() { return externalReference; }
    public String getDescription() { return description; }
}
