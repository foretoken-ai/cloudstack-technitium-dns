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
import org.apache.cloudstack.api.response.SuccessResponse;
import org.apache.cloudstack.dns.DnsZone;

/** Rotate one zone's ownership key. Root admin only. */
@APICommand(name = RotateTechnitiumZoneOwnershipCmd.APINAME,
        description = "Rotate the ownership key of a Technitium DNS zone",
        responseObject = SuccessResponse.class,
        since = "4.23.0",
        authorized = {RoleType.Admin})
public class RotateTechnitiumZoneOwnershipCmd extends BaseCmd {

    public static final String APINAME = "rotateTechnitiumZoneOwnership";

    @Inject
    private TechnitiumOwnershipService ownershipManager;

    @ACL(accessType = SecurityChecker.AccessType.OperateEntry)
    @Parameter(name = ApiConstants.DNS_ZONE_ID, type = CommandType.UUID, entityType = DnsZoneResponse.class,
            required = true, description = "the ID of the DNS zone")
    private Long dnsZoneId;

    @Parameter(name = "confirmzonename", type = CommandType.STRING, required = true,
            description = "the exact zone name, as confirmation")
    private String confirmZoneName;

    @Override
    public long getEntityOwnerId() {
        final DnsZone zone = _entityMgr.findById(DnsZone.class, dnsZoneId);
        return zone == null ? Account.ACCOUNT_ID_SYSTEM : zone.getAccountId();
    }

    @Override
    public void execute() {
        ownershipManager.rotateOwnership(dnsZoneId, confirmZoneName);
        final SuccessResponse response = new SuccessResponse();
        response.setResponseName(getCommandName());
        setResponseObject(response);
    }
}
