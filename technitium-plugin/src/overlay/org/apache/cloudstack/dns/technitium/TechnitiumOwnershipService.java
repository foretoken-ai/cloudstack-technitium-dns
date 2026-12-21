/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.util.List;

import com.cloud.utils.component.PluggableService;

/**
 * Proxy-safe ownership service contract used by API command beans.
 *
 * CloudStack applies JDK proxies to manager beans. Commands must inject an interface implemented
 * by that proxy rather than the concrete manager class.
 */
public interface TechnitiumOwnershipService extends PluggableService {
    TechnitiumOwnershipManager.ZoneOwnershipReport getZoneOwnershipById(Long zoneId);
    TechnitiumOwnershipManager.ZoneOwnershipReport getZoneOwnershipForReconciliation(String zoneUuid);
    List<TechnitiumOwnershipManager.OwnershipProblem> reconcile();
    void rotateOwnership(Long zoneId, String confirmZoneName);
    void repairOwnershipMarker(Long zoneId, String confirmZoneName);
    void releaseOwnership(Long zoneId, String confirmZoneName);
}
