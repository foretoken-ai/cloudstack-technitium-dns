/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import javax.inject.Inject;

import com.cloud.user.Account;
import org.apache.cloudstack.acl.RoleType;
import org.apache.cloudstack.acl.SecurityChecker;
import org.apache.cloudstack.api.ACL;
import org.apache.cloudstack.api.APICommand;
import org.apache.cloudstack.api.ApiConstants;
import org.apache.cloudstack.api.BaseCmd;
import org.apache.cloudstack.api.Parameter;
import org.apache.cloudstack.api.response.DnsZoneResponse;
import org.apache.cloudstack.dns.DnsZone;

/**
 * Read-only ownership status for one zone.
 *
 * <p>On-demand by design: it costs one Technitium query, which is why nothing calls it from
 * {@code listDnsZones}.
 */
@APICommand(name = GetTechnitiumZoneOwnershipCmd.APINAME,
        description = "Get the ownership state of a Technitium DNS zone",
        responseObject = TechnitiumOwnershipResponse.class,
        since = "4.23.0",
        authorized = {RoleType.Admin, RoleType.ResourceAdmin, RoleType.DomainAdmin, RoleType.User})
public class GetTechnitiumZoneOwnershipCmd extends BaseCmd {

    public static final String APINAME = "getTechnitiumZoneOwnership";

    @Inject
    private TechnitiumOwnershipService ownershipManager;

    @ACL(accessType = SecurityChecker.AccessType.UseEntry)
    @Parameter(name = ApiConstants.DNS_ZONE_ID, type = CommandType.UUID, entityType = DnsZoneResponse.class,
            required = true, description = "the ID of the DNS zone")
    private Long dnsZoneId;

    @Override
    public long getEntityOwnerId() {
        final DnsZone zone = _entityMgr.findById(DnsZone.class, dnsZoneId);
        return zone == null ? Account.ACCOUNT_ID_SYSTEM : zone.getAccountId();
    }

    public Long getDnsZoneId() {
        return dnsZoneId;
    }

    @Override
    public void execute() {
        // A CommandType.UUID parameter with an entityType is resolved to the internal id before
        // execute() runs, so this is the numeric dns_zone.id, not a UUID string.
        final TechnitiumOwnershipManager.ZoneOwnershipReport report =
                ownershipManager.getZoneOwnershipById(dnsZoneId);
        if (report == null) {
            throw new com.cloud.exception.InvalidParameterValueException("No such DNS zone: " + dnsZoneId);
        }
        final TechnitiumOwnershipResponse response = new TechnitiumOwnershipResponse();
        response.setZoneUuid(report.getZoneUuid());
        response.setZoneName(report.getZoneName());
        response.setState(report.getStatus().name());
        response.setEvidence(report.getComposition());
        response.setDestructiveAllowed(report.isDestructiveAllowed());
        response.setRemedy(report.getStatus().remedy());
        response.setObjectName("technitiumzoneownership");
        response.setResponseName(getCommandName());
        setResponseObject(response);
    }
}
