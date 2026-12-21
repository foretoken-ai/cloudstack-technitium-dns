/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */

package com.cloud.utils.db;

/** Test-only no-contention lock. */
public final class GlobalLock {
    private GlobalLock() { }
    public static GlobalLock getInternLock(final String name) { return new GlobalLock(); }
    public boolean lock(final int seconds) { return true; }
    public void unlock() { }
    public void releaseRef() { }
}
