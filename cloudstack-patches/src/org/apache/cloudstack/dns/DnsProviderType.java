/*
 * Patch for Apache CloudStack 4.23.0.0
 *
 * The shipped org.apache.cloudstack.dns.DnsProviderType is an enum with a single
 * constant (PowerDNS). A third-party DNS provider cannot declare itself without
 * the enum containing its type, so this adds Technitium.
 *
 * Verified against the original class on 2026-11-01:
 *   - major version 55 (Java 11 target), no interfaces, no extra fields,
 *     no custom methods — only the constant, values(), valueOf(), <init>, <clinit>.
 *   - Ordinal stability: PowerDNS stays 0. Existing records are unaffected.
 *   - The stored provider type is the enum NAME (VARCHAR), so adding a constant
 *     cannot reinterpret an existing row.
 *
 * Backup of the original jar: /var/backups/cloudstack/20261101T080216Z/
 */
package org.apache.cloudstack.dns;

public enum DnsProviderType {
    PowerDNS,
    Technitium
}

// Original Apache CloudStack license header (kept at the end of the file so the compiled class's
// line numbers, and therefore its hash-pinned bytes in install/patch-manifest.txt, do not change):
//
// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

/*
 * Modifications Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai).
 * Modified from Apache CloudStack; the original work is licensed to the ASF under the Apache License 2.0.
 */
