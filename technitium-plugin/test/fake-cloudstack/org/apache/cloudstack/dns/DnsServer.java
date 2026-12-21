/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

package org.apache.cloudstack.dns;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Test-only mutable DNS-server value object. */
public final class DnsServer {
    private final String name;
    private final String url;
    private final String apiKey;
    private final String uuid;
    private final Integer port;
    private final boolean publicServer;
    private final List<String> nameServers;
    private final Map<String, String> details;

    public DnsServer(final String name, final String url, final String apiKey, final String uuid,
            final Integer port, final boolean publicServer, final List<String> nameServers,
            final Map<String, String> details) {
        this.name = name;
        this.url = url;
        this.apiKey = apiKey;
        this.uuid = uuid;
        this.port = port;
        this.publicServer = publicServer;
        this.nameServers = nameServers == null ? null : new ArrayList<>(nameServers);
        this.details = details == null ? new LinkedHashMap<String, String>() : new LinkedHashMap<>(details);
    }

    public String getName() { return name; }
    public String getUrl() { return url; }
    public String getDnsApiKey() { return apiKey; }
    public String getUuid() { return uuid; }
    public Integer getPort() { return port; }
    public boolean getPublicServer() { return publicServer; }
    public List<String> getNameServers() { return nameServers == null ? null : new ArrayList<>(nameServers); }
    public String getDetail(final String key) { return details.get(key); }
}
