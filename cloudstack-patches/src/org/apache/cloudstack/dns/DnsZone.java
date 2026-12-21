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

package org.apache.cloudstack.dns;

import java.util.List;

import org.apache.cloudstack.acl.ControlledEntity;
import org.apache.cloudstack.api.Identity;
import org.apache.cloudstack.api.InternalIdentity;

public interface DnsZone extends InternalIdentity, Identity, ControlledEntity {
    enum ZoneType {
        Public, Private
    }
    enum State {
        Active, Inactive
    }

    String getName();

    long getDnsServerId();

    long getAccountId();

    ZoneType getType();

    String getDescription();

    List<Long> getAssociatedNetworks();

    State getState();

    /**
     * LOCAL PATCH (cloudstack-technitium-dns): expose the opaque external reference.
     *
     * <p>The framework already persists whatever the provider returns from
     * {@code provisionZone()} into {@code dns_zone.external_reference}. Until now no caller
     * could read it back, so the ownership key written there was write-only.
     *
     * <p><b>Secret.</b> It carries the per-zone ownership key. It must never be returned by
     * {@code DnsZoneResponse}, placed in an event description, or logged. Only the provider and
     * the ownership manager may read it.
     *
     * <p>The default preserves source and binary compatibility for third-party {@code DnsZone}
     * implementations. The package-owned {@code DnsZoneVO} overrides it with the persisted value.
     */
    default String getExternalReference() {
        return null;
    }
}

// Modifications Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai).
// Modified from Apache CloudStack; the original work is licensed to the ASF under the Apache License 2.0.
