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

/**
 * Target-classpath regression checks for the Isolated-association routing probe.
 *
 * <p>The probe derives the tier gateway from the network CIDR and pings it from the management
 * server. A wrong derivation does not fail loudly — it pings a host that never answers and refuses
 * every association — so the arithmetic is pinned here rather than discovered in production.
 */
public final class GatewayProbeTest {
    private static int passed;
    private static int failed;

    private GatewayProbeTest() { }

    public static void main(final String[] args) {
        expect("203.0.113.0/24", "203.0.113.1");
        expect("198.51.100.128/25", "198.51.100.129");
        expect("10.0.0.0/8", "10.0.0.1");
        expect("172.16.5.0/23", "172.16.4.1");
        expect("0.0.0.0/0", "0.0.0.1");
        // Anything the probe cannot derive safely must return null, so the caller reports
        // "not probed" rather than pinging a guessed address.
        expectNull("203.0.113.0");
        expectNull("300.1.1.0/24");
        expectNull("abc/24");
        expectNull("203.0.113.0/33");
        expectNull("fd00::/64");
        expectNull("");
        expectNull(null);
        System.out.println();
        System.out.println("gateway probe passed: " + passed + " failed: " + failed);
        if (failed != 0) {
            System.exit(1);
        }
    }

    private static void expect(final String cidr, final String gateway) {
        final String actual = DnsProviderManagerImpl.firstHostOf(cidr);
        check("GP", cidr + " -> " + gateway, gateway.equals(actual), actual);
    }

    private static void expectNull(final String cidr) {
        final String actual = DnsProviderManagerImpl.firstHostOf(cidr);
        check("GP", String.valueOf(cidr) + " -> no probe", actual == null, actual);
    }

    private static void check(final String id, final String description, final boolean ok,
                              final String actual) {
        if (ok) {
            passed++;
            System.out.println("  ok   " + id + "  " + description);
        } else {
            failed++;
            System.out.println("  FAIL " + id + "  " + description + " (got " + actual + ")");
        }
    }
}
