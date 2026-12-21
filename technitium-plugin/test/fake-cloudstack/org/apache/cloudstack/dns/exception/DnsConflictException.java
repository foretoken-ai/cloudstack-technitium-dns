/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

package org.apache.cloudstack.dns.exception;

/** Test-only conflict failure. */
public final class DnsConflictException extends DnsProviderException {
    private static final long serialVersionUID = 1L;
    public DnsConflictException(final String message) { super(message); }
}
