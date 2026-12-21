/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.util.ArrayList;
import java.util.List;

import javax.inject.Inject;

import com.cloud.user.Account;
import org.apache.cloudstack.acl.RoleType;
import org.apache.cloudstack.api.APICommand;
import org.apache.cloudstack.api.BaseCmd;
import org.apache.cloudstack.api.Parameter;
import org.apache.cloudstack.api.response.ListResponse;

/**
 * Report every zone whose ownership is not healthy.
 *
 * <p><b>Reports only.</b> It never adopts, repairs, rotates or re-signs anything.
 * A reconciler that "fixes" what it finds is an adoption mechanism with a maintenance label on it:
 * anything able to mint a marker from a broken one is able to take over any zone.
 *
 * <p>Costs one Technitium query per zone, which is why it is an explicit command rather than part of
 * {@code listDnsZones}.
 */
@APICommand(name = ReconcileTechnitiumZoneOwnershipCmd.APINAME,
        description = "Report DNS zones whose ownership state is not healthy",
        responseObject = TechnitiumOwnershipResponse.class,
        since = "4.23.0",
        authorized = {RoleType.Admin})
public class ReconcileTechnitiumZoneOwnershipCmd extends BaseCmd {

    public static final String APINAME = "reconcileTechnitiumZoneOwnership";

    @Inject
    private TechnitiumOwnershipService ownershipManager;

    /** Optional: restrict the report to one zone. */
    @Parameter(name = "zoneuuid", type = CommandType.STRING, required = false,
            description = "limit the report to a single zone UUID")
    private String zoneUuid;

    @Override
    public long getEntityOwnerId() {
        return Account.ACCOUNT_ID_SYSTEM;
    }

    @Override
    public void execute() {
        final ListResponse<TechnitiumOwnershipResponse> response = new ListResponse<>();
        final List<TechnitiumOwnershipResponse> responses = new ArrayList<>();
        if (zoneUuid != null && !zoneUuid.trim().isEmpty()) {
            final TechnitiumOwnershipManager.ZoneOwnershipReport report =
                    ownershipManager.getZoneOwnershipForReconciliation(zoneUuid.trim());
            if (report == null) {
                throw new com.cloud.exception.InvalidParameterValueException("No such DNS zone: " + zoneUuid);
            }
            if (!report.isDestructiveAllowed() && report.getStatus() != OwnershipStatus.IMPORTED) {
                final TechnitiumOwnershipResponse r = new TechnitiumOwnershipResponse();
                r.setZoneUuid(report.getZoneUuid());
                r.setZoneName(report.getZoneName());
                r.setState(report.getStatus().name());
                r.setEvidence(report.getComposition());
                r.setDestructiveAllowed(false);
                r.setRemedy(report.getStatus().remedy());
                r.setObjectName("technitiumzoneownership");
                responses.add(r);
            }
        } else {
            final List<TechnitiumOwnershipManager.OwnershipProblem> problems = ownershipManager.reconcile();
            for (final TechnitiumOwnershipManager.OwnershipProblem problem : problems) {
                final TechnitiumOwnershipResponse r = new TechnitiumOwnershipResponse();
                r.setZoneUuid(problem.getZoneUuid());
                r.setZoneName(problem.getZoneName());
                r.setState(problem.getStatus().name());
                r.setEvidence(problem.getStatus().summary());
                r.setDestructiveAllowed(false);
                r.setRemedy(problem.getRemedy());
                r.setObjectName("technitiumzoneownership");
                responses.add(r);
            }
        }
        response.setResponses(responses, responses.size());
        response.setResponseName(getCommandName());
        setResponseObject(response);
    }
}
