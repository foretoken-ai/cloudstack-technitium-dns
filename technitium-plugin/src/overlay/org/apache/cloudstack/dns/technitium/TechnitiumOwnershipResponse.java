/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import com.cloud.serializer.Param;
import com.google.gson.annotations.SerializedName;
import org.apache.cloudstack.api.ApiConstants;
import org.apache.cloudstack.api.BaseResponse;

/**
 * Operator-facing ownership status for one zone.
 *
 * <p>Contains a state, the evidence that produced it, and the remedy. It does <b>not</b> contain
 * the external reference, the ownership key or a MAC. If a field that looks like a secret
 * ever appears here, that is the defect.
 */
public class TechnitiumOwnershipResponse extends BaseResponse {

    @SerializedName(ApiConstants.ID)
    @Param(description = "CloudStack zone UUID")
    private String zoneUuid;

    @SerializedName(ApiConstants.NAME)
    @Param(description = "canonical zone name")
    private String zoneName;

    @SerializedName("ownershipstate")
    @Param(description = "ownership state: VALID, ROTATING, IMPORTED, LEGACY_V1, MALFORMED, and other fail-closed states")
    private String state;

    @SerializedName("evidence")
    @Param(description = "what was observed, e.g. '1 matching, 1 foreign-kid'")
    private String evidence;

    @SerializedName("destructiveallowed")
    @Param(description = "whether update and delete are permitted for this zone")
    private Boolean destructiveAllowed;

    @SerializedName("remedy")
    @Param(description = "the action an operator should take")
    private String remedy;

    public void setZoneUuid(final String v) {
        this.zoneUuid = v;
    }

    public void setZoneName(final String v) {
        this.zoneName = v;
    }

    public void setState(final String v) {
        this.state = v;
    }

    public void setEvidence(final String v) {
        this.evidence = v;
    }

    public void setDestructiveAllowed(final Boolean v) {
        this.destructiveAllowed = v;
    }

    public void setRemedy(final String v) {
        this.remedy = v;
    }
}
