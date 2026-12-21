/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

package org.apache.logging.log4j;

/** Test-only no-output logger factory. */
public final class LogManager {
    private static final Logger LOGGER = new Logger();
    private LogManager() { }
    public static Logger getLogger(final Class<?> type) { return LOGGER; }
}
