/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

/**
 * Outcome of an ownership check for one zone.
 *
 * <p>Every authorization decision in v2 is made from this type. There is deliberately no
 * stringly-typed comparison anywhere downstream: a caller asks {@link #allowsDestructive()}
 * and nothing else. Adding a state here forces every switch site to be revisited, which is
 * the point.
 *
 * <p>Only {@link #VALID} and {@link #ROTATING} permit zone destruction or option mutation.
 * Everything else refuses. {@link #UNREACHABLE} refuses too: "we could not ask" is not
 * "yes".
 *
 * <p>An imported zone has one explicit row-only native-unmanage path. A previously verified
 * owned release has a separate, persisted pre-cleanup journal and post-cleanup pending state that
 * permit a root-admin retry only after identity binding and marker absence are proved again. No
 * damaged or markerless owned row is a generic bypass,
 * and no release path ever deletes a remote zone.
 */
public enum OwnershipStatus {

    /** Current external reference and TXT marker agree. */
    VALID(true, "ownership verified",

            "no action required"),

    /**
     * The current marker verifies and a second marker for another key is still present.
     * Destruction is allowed because the authoritative pair agrees; the leftover is stale
     * data for the reconciler to remove.
     */
    ROTATING(true, "ownership verified; a second marker remains from a rotation",

            "run the explicit repair/cleanup action to remove stale ownership values"),

    /** Marker cleanup completed, and CloudStack native unmanage is the only remaining action. */
    RELEASE_PENDING(false, "owned release is pending native CloudStack unmanage",

            "use the root-admin release operation again; it must prove the reserved name is empty"),

    /** Registered as an external zone: no external reference, so CloudStack holds no key. */
    IMPORTED(false, "zone is registered as external and is not owned by CloudStack",

            "native unmanage removes only the CloudStack row; claim/adoption remains deferred and the zone is never deleted remotely"),

    /** A v1 prefix-only marker from the current implementation. Never delete authority. */
    LEGACY_V1(false, "zone carries a v1 marker that carries no proof",

            "perform the separately authorized out-of-band migration or repair; a v1 marker is never delete authority"),

    /** No marker at the reserved name. */
    MISSING(false, "zone carries no ownership marker",

            "repair the marker from the key CloudStack still holds; a release retry requires a previously persisted completion state"),

    /** Marker present but structurally invalid, or with duplicated / unknown fields. */
    MALFORMED(false, "ownership marker is structurally invalid",

            "repair the marker from the CloudStack key; a damaged row has no release retry authority"),

    /** Marker version is not understood by this build. */
    UNKNOWN_VERSION(false, "ownership marker version is not supported by this plugin build",

            "upgrade the plugin to the build that wrote this marker, or repair it; no release retry is allowed"),

    /** No marker matches the fingerprint of the key in the external reference. */
    KID_MISMATCH(false, "no marker matches the key fingerprint held by CloudStack",

            "repair the marker from the CloudStack key; if that key is lost, perform an audited ownership replacement"),

    /** A marker matched on fingerprint but did not authenticate. */
    INVALID_MAC(false, "ownership marker did not authenticate",

            "inspect before acting; repair from the CloudStack key, or perform an audited replacement"),

    /** Technitium could not be queried. */
    UNREACHABLE(false, "Technitium could not be queried",

            "retry with bounded backoff; only a previously persisted release state may retry after absence proof");

    private final boolean destructiveAllowed;
    private final String summary;
    private final String remedy;

    OwnershipStatus(final boolean destructiveAllowed, final String summary, final String remedy) {
        this.destructiveAllowed = destructiveAllowed;
        this.summary = summary;
        this.remedy = remedy;
    }

    /** True only for {@link #VALID} and {@link #ROTATING}. */
    public boolean allowsDestructive() {
        return destructiveAllowed;
    }

    /** One line, safe to log and to place in an API response. */
    public String summary() {
        return summary;
    }

    /** What the operator should do next. Never contains secret material. */
    public String remedy() {
        return remedy;
    }

    /** A refusal message that names the state and the remedy, for exceptions and API errors. */
    public String refusal() {
        return summary + " (" + name() + "). Remedy: " + remedy;
    }
}
