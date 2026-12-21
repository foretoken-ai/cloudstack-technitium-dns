/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

package org.apache.cloudstack.dns;

import java.util.ArrayList;
import java.util.List;

/** Test-only DNS-record value object. */
public final class DnsRecord {
    public enum RecordType { A, AAAA, CNAME, PTR, NS, TXT, MX, SRV }

    private final String name;
    private final RecordType type;
    private final List<String> contents;
    private final int ttl;

    public DnsRecord(final String name, final RecordType type, final List<String> contents, final int ttl) {
        this.name = name;
        this.type = type;
        this.contents = contents == null ? null : new ArrayList<>(contents);
        this.ttl = ttl;
    }

    public String getName() { return name; }
    public RecordType getType() { return type; }
    public List<String> getContents() { return contents == null ? null : new ArrayList<>(contents); }
    public int getTtl() { return ttl; }
}
