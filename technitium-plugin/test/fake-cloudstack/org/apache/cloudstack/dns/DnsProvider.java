/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

package org.apache.cloudstack.dns;

import java.util.List;

import org.apache.cloudstack.dns.exception.DnsProviderException;

/** Test-only CloudStack 4.23 compatibility surface. */
public interface DnsProvider {
    DnsProviderType getProviderType();
    void validate(DnsServer server) throws Exception;
    String validateAndResolveServer(DnsServer server) throws Exception;
    boolean dnsZoneExists(DnsServer server, DnsZone zone);
    String provisionZone(DnsServer server, DnsZone zone) throws DnsProviderException;
    void deleteZone(DnsServer server, DnsZone zone) throws DnsProviderException;
    void updateZone(DnsServer server, DnsZone zone) throws DnsProviderException;
    String addRecord(DnsServer server, DnsZone zone, DnsRecord record) throws DnsProviderException;
    List<DnsRecord> listRecords(DnsServer server, DnsZone zone) throws DnsProviderException;
    boolean dnsRecordExists(DnsServer server, DnsZone zone, String name, String type)
            throws DnsProviderException;
    String updateRecord(DnsServer server, DnsZone zone, DnsRecord record) throws DnsProviderException;
    String deleteRecord(DnsServer server, DnsZone zone, DnsRecord record) throws DnsProviderException;
}
