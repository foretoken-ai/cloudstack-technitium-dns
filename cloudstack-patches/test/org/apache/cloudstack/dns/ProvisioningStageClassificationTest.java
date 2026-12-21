/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.
package org.apache.cloudstack.dns;

import java.io.IOException;

import org.apache.cloudstack.dns.exception.DnsConflictException;
import org.apache.cloudstack.dns.exception.DnsTransportException;

/** Target-classpath regression checks for the manager's secret-free provisioning classifier. */
public final class ProvisioningStageClassificationTest {
    private ProvisioningStageClassificationTest() { }

    public static void main(final String[] args) throws Exception {
        check(DnsProviderManagerImpl.DNS_PROVISION_PROFILE_REFUSED,
                DnsProviderManagerImpl.classifyProvisioningFailure(new RuntimeException(
                        DnsProviderManagerImpl.DNS_PROVISION_PROFILE_REFUSED)));
        check(DnsProviderManagerImpl.DNS_PROVISION_CATALOG_UNAVAILABLE,
                DnsProviderManagerImpl.classifyProvisioningFailure(new RuntimeException(
                        DnsProviderManagerImpl.DNS_PROVISION_CATALOG_UNAVAILABLE)));
        check(DnsProviderManagerImpl.DNS_PROVISION_CREATE_FAILED,
                DnsProviderManagerImpl.classifyProvisioningFailure(new RuntimeException(
                        DnsProviderManagerImpl.DNS_PROVISION_CREATE_FAILED)));
        check(DnsProviderManagerImpl.DNS_PROVISION_MEMBERSHIP_FAILED,
                DnsProviderManagerImpl.classifyProvisioningFailure(new RuntimeException(
                        DnsProviderManagerImpl.DNS_PROVISION_MEMBERSHIP_FAILED)));
        check(DnsProviderManagerImpl.DNS_PROVISION_OWNERSHIP_FAILED,
                DnsProviderManagerImpl.classifyProvisioningFailure(new RuntimeException(
                        DnsProviderManagerImpl.DNS_PROVISION_OWNERSHIP_FAILED)));
        check(DnsProviderManagerImpl.DNS_PROVISION_AUTHORITY_FAILED,
                DnsProviderManagerImpl.classifyProvisioningFailure(new RuntimeException(
                        DnsProviderManagerImpl.DNS_PROVISION_AUTHORITY_FAILED)));
        check(DnsProviderManagerImpl.DNS_PROVISION_TRANSPORT_FAILED,
                DnsProviderManagerImpl.classifyProvisioningFailure(new RuntimeException(
                        DnsProviderManagerImpl.DNS_PROVISION_TRANSPORT_FAILED)));
        check(DnsProviderManagerImpl.DNS_PROVISION_ALLOCATION_FAILED,
                DnsProviderManagerImpl.classifyProvisioningFailure(new RuntimeException(
                        DnsProviderManagerImpl.DNS_PROVISION_ALLOCATION_FAILED)));

        check(DnsProviderManagerImpl.DNS_PROVISION_TRANSPORT_FAILED,
                DnsProviderManagerImpl.classifyProvisioningFailure(new DnsTransportException(
                        "synthetic failure", new IOException())));
        check(DnsProviderManagerImpl.DNS_PROVISION_CREATE_FAILED,
                DnsProviderManagerImpl.classifyProvisioningFailure(new DnsConflictException(
                        "synthetic failure")));
        check(DnsProviderManagerImpl.DNS_PROVISION_CREATE_FAILED,
                DnsProviderManagerImpl.classifyProvisioningFailure(new RuntimeException(
                        "synthetic zone catalog detail URL response token marker")));
        check(DnsProviderManagerImpl.DNS_PROVISION_ALLOCATION_FAILED,
                DnsProviderManagerImpl.allocationFailureCode());
        System.out.println("RESULT: PROVISIONING STAGE CLASSIFICATION TEST PASSED");
    }

    private static void check(final String expected, final String actual) {
        if (!expected.equals(actual)) {
            throw new AssertionError("stable classifier assertion failed");
        }
    }
}
