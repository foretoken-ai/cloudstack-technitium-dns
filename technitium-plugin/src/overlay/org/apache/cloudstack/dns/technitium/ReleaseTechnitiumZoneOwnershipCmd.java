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

/**
 * Release a zone from CloudStack management.
 *
 * <p><b>This never deletes the remote zone.</b> An imported zone uses native row-only unmanage.
 * An owned v2 zone must first persist and read back an identity-bound pre-cleanup journal, verify
 * ownership, remove every exact reserved-name marker value, persist and read back a post-cleanup
 * pending state, prove the marker name is empty, and then use native unmanage. If native unmanage
 * fails after marker cleanup, a later root-admin retry is allowed only for that persisted,
 * identity-bound state and only after a fresh marker-absence proof.
 * Damaged, missing, legacy, mismatched, unknown-version and unreachable ownership states do not
 * receive this retry state and remain refused. Imported-zone claim/adoption is separate and
 * remains deferred.
 *
 * <p>Root-admin only, and the caller must echo the exact zone name: unmanaging is how a zone stops
 * being protected, so it must be deliberate rather than a typo away.
 */
@APICommand(name = ReleaseTechnitiumZoneOwnershipCmd.APINAME,
        description = "Release a zone from CloudStack DNS management without deleting it in DNS",
        responseObject = SuccessResponse.class,
        since = "4.23.0",
        authorized = {RoleType.Admin})
public class ReleaseTechnitiumZoneOwnershipCmd extends BaseCmd {

    public static final String APINAME = "releaseTechnitiumZoneOwnership";

    @Inject
    private TechnitiumOwnershipService ownershipManager;

    @ACL(accessType = SecurityChecker.AccessType.OperateEntry)
    @Parameter(name = ApiConstants.DNS_ZONE_ID, type = CommandType.UUID, entityType = DnsZoneResponse.class,
            required = true, description = "the ID of the DNS zone to release")
    private Long dnsZoneId;

    @Parameter(name = "confirmzonename", type = CommandType.STRING, required = true,
            description = "the exact zone name, as confirmation that this is the intended zone")
    private String confirmZoneName;

    @Override
    public long getEntityOwnerId() {
        final DnsZone zone = _entityMgr.findById(DnsZone.class, dnsZoneId);
        return zone == null ? Account.ACCOUNT_ID_SYSTEM : zone.getAccountId();
    }

    @Override
    public void execute() {
        ownershipManager.releaseOwnership(dnsZoneId, confirmZoneName);
        final SuccessResponse response = new SuccessResponse();
        response.setResponseName(getCommandName());
        setResponseObject(response);
    }
}
