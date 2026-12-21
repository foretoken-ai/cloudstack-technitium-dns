/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

package org.apache.cloudstack.dns.exception;

/** Test-only operation failure. */
public final class DnsOperationException extends DnsProviderException {
    private static final long serialVersionUID = 1L;
    public DnsOperationException(final String message) { super(message); }
}
