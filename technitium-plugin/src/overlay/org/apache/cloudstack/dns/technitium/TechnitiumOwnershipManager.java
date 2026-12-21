/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.util.ArrayList;
import java.util.List;

import javax.inject.Inject;

import com.cloud.event.ActionEvent;
import com.cloud.exception.InvalidParameterValueException;
import com.cloud.exception.PermissionDeniedException;
import com.cloud.user.Account;
import com.cloud.user.AccountManager;
import com.cloud.utils.component.ManagerBase;
import com.cloud.utils.db.GlobalLock;
import com.cloud.utils.exception.CloudRuntimeException;
import java.security.SecureRandom;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.cloudstack.context.CallContext;

import org.apache.cloudstack.dns.DnsProviderManager;
import org.apache.cloudstack.dns.DnsProviderType;
import org.apache.cloudstack.dns.dao.DnsServerDao;
import org.apache.cloudstack.dns.dao.DnsZoneDao;
import org.apache.cloudstack.dns.vo.DnsServerVO;
import org.apache.cloudstack.dns.vo.DnsZoneVO;

/**
 * Ownership lifecycle: status and reconciliation.
 *
 * <p>This is the class that may hold DAOs. {@code SEC-16} forbids DAO access <b>in the provider</b>;
 * it says nothing about a manager, and the split is deliberate — the provider does marker I/O and
 * pure crypto, this class does privileged inventory.
 *
 * <p>The manager exposes on-demand status and reconciliation plus root-admin repair, rotation and
 * safe release. Reconciliation and startup inspection are read-only; every mutation is explicit,
 * confirmed by exact zone name, audited, and serialized with the provider's per-zone lock.
 *
 * <p>Both methods are on-demand. Nothing here is called from {@code listDnsZones}: verifying every
 * zone during a list request would turn one API call into an unbounded number of Technitium calls
 *
 */
public class TechnitiumOwnershipManager extends ManagerBase implements TechnitiumOwnershipService {

    private static final Logger LOG = LogManager.getLogger(TechnitiumOwnershipManager.class);
    private static final int MAX_RECONCILE_ZONES = 100;

    /** Per-zone keys come from the platform CSPRNG, exactly like the provider's. */
    private static final SecureRandom OWNERSHIP_RANDOM = new SecureRandom();

    @Inject
    private DnsZoneDao dnsZoneDao;

    @Inject
    private DnsServerDao dnsServerDao;

    @Inject
    private TechnitiumProvider technitiumProvider;

    @Inject
    private AccountManager accountManager;

    @Inject
    private DnsProviderManager dnsProviderManager;

    /*
     * The production boundary is built from the injected DAOs/provider below. The package-private
     * seam is only for the exact-target manager test: it still invokes this manager's public
     * release operation, lock, authorization hook, phase machine, and native-unmanage boundary,
     * without manufacturing a management-server Spring context.
     */
    private final ReleaseBoundary releaseBoundaryOverride;
    private final ReleaseAuthorization releaseAuthorizationOverride;

    public TechnitiumOwnershipManager() {
        releaseBoundaryOverride = null;
        releaseAuthorizationOverride = null;
    }

    TechnitiumOwnershipManager(final ReleaseBoundary releaseBoundary,
                               final ReleaseAuthorization releaseAuthorization) {
        releaseBoundaryOverride = releaseBoundary;
        releaseAuthorizationOverride = releaseAuthorization;
    }

    interface ReleaseAuthorization {
        Account requireRootAdmin(String operation);
    }

    interface ReleaseBoundary {
        /** Acquire the per-zone operation lock; false means another operation holds it. */
        boolean acquireLock(Long zoneId);

        void releaseLock(Long zoneId);

        ReleaseRecord load(Long zoneId) throws Exception;

        VerifyResult inspect(ReleaseRecord record) throws Exception;

        void persist(ReleaseRecord record, ReleasePendingReference state) throws Exception;

        void removeAndVerifyMarkers(ReleaseRecord record, ReleasePendingReference journal) throws Exception;

        void verifyMarkersAbsent(ReleaseRecord record) throws Exception;

        void unmanage(ReleaseRecord record) throws Exception;

        boolean rowStillPresent(ReleaseRecord record) throws Exception;
    }

    static final class ReleaseRecord {
        private final Long zoneId;
        private final String zoneName;
        private final ZoneIdentity identity;
        private String externalReference;

        ReleaseRecord(final Long zoneId, final String zoneName, final ZoneIdentity identity,
                      final String externalReference) {
            this.zoneId = zoneId;
            this.zoneName = zoneName;
            this.identity = identity;
            this.externalReference = externalReference;
        }

        Long zoneId() {
            return zoneId;
        }

        String zoneName() {
            return zoneName;
        }

        ZoneIdentity identity() {
            return identity;
        }

        String externalReference() {
            return externalReference;
        }

        void setExternalReference(final String value) {
            externalReference = value;
        }
    }

    @Override
    public List<Class<?>> getCommands() {
        final List<Class<?>> commands = new ArrayList<>();
        commands.add(GetTechnitiumZoneOwnershipCmd.class);
        commands.add(ReleaseTechnitiumZoneOwnershipCmd.class);
        commands.add(ReconcileTechnitiumZoneOwnershipCmd.class);
        commands.add(RotateTechnitiumZoneOwnershipCmd.class);
        commands.add(RepairTechnitiumZoneOwnershipCmd.class);
        // Account cleanup is deliberately not exposed as a row-deleting command. Startup and
        // reconciliation report orphaned rows; lifecycle cleanup must use CloudStack's native
        // unmanage path so network mappings and NIC details are removed consistently.
        return commands;
    }

    /**
     * One zone's ownership state. Carries no key, no MAC and no external reference — an operator
     * needs to know whether it is safe to act, not what the secret is.
     */
    public static final class ZoneOwnershipReport {
        private final String zoneUuid;
        private final String zoneName;
        private final OwnershipStatus status;
        private final String composition;
        private final boolean destructiveAllowed;

        ZoneOwnershipReport(final String zoneUuid, final String zoneName, final VerifyResult result) {
            this.zoneUuid = zoneUuid;
            this.zoneName = zoneName;
            this.status = result.status();
            this.composition = result.composition();
            this.destructiveAllowed = result.allowsDestructive();
        }

        public String getZoneUuid() {
            return zoneUuid;
        }

        public String getZoneName() {
            return zoneName;
        }

        public OwnershipStatus getStatus() {
            return status;
        }

        public String getComposition() {
            return composition;
        }

        public boolean isDestructiveAllowed() {
            return destructiveAllowed;
        }

        /** Operator-facing line: state, evidence, and what to do about it. Never secret. */
        public String getSummary() {
            return status.summary() + " [" + composition + "] — " + status.remedy();
        }

        @Override
        public String toString() {
            return zoneName + ": " + status + " (" + composition + ")";
        }
    }

    /** A zone that needs attention, with the action an operator would take. */
    public static final class OwnershipProblem {
        private final String zoneUuid;
        private final String zoneName;
        private final OwnershipStatus status;
        private final String remedy;

        OwnershipProblem(final ZoneOwnershipReport report) {
            this.zoneUuid = report.getZoneUuid();
            this.zoneName = report.getZoneName();
            this.status = report.getStatus();
            this.remedy = report.getStatus().remedy();
        }

        public String getZoneUuid() {
            return zoneUuid;
        }

        public String getZoneName() {
            return zoneName;
        }

        public OwnershipStatus getStatus() {
            return status;
        }

        public String getRemedy() {
            return remedy;
        }
    }

    /**
     * Status for one zone, by CloudStack zone UUID.
     *
     * @return the report, or {@code null} when no such live zone exists
     */
    /** Status by internal dns_zone id — what the API layer hands us after UUID resolution. */
    public ZoneOwnershipReport getZoneOwnershipById(final Long zoneId) {
        final DnsZoneVO zone = requireAccessibleZone(zoneId);
        final DnsServerVO server = requireTechnitiumServer(zone);
        return new ZoneOwnershipReport(zone.getUuid(), zone.getName(), inspect(zone, server));
    }

    public ZoneOwnershipReport getZoneOwnership(final String zoneUuid) {
        final DnsZoneVO zone = dnsZoneDao.findByUuid(zoneUuid);
        if (zone == null) {
            return null;
        }
        checkCallerAccess(zone);
        final DnsServerVO server = requireTechnitiumServer(zone);
        return new ZoneOwnershipReport(zone.getUuid(), zone.getName(), inspect(zone, server));
    }

    public ZoneOwnershipReport getZoneOwnershipForReconciliation(final String zoneUuid) {
        requireRootAdmin("reconcile zone ownership");
        return getZoneOwnership(zoneUuid);
    }

    /**
     * Every managed zone that is not in a healthy state. Reports only — it never adopts, repairs or
     * rotates anything. A reconciler that "fixes" what it finds is an adoption mechanism
     * wearing a maintenance hat.
     */
    public List<OwnershipProblem> reconcile() {
        requireRootAdmin("reconcile zone ownership");
        final List<OwnershipProblem> problems = new ArrayList<>();
        int scanned = 0;
        for (final DnsZoneVO zone : dnsZoneDao.listAll()) {
            final DnsServerVO server = dnsServerDao.findById(zone.getDnsServerId());
            if (!isTechnitium(server)) {
                continue;
            }
            if (++scanned > MAX_RECONCILE_ZONES) {
                throw new CloudRuntimeException("Ownership reconciliation exceeds the synchronous limit of "
                        + MAX_RECONCILE_ZONES + " zones; use a filtered or asynchronous run.");
            }
            final VerifyResult result = inspect(zone, server);
            // IMPORTED is a legitimate resting state, not a problem: the zone was deliberately
            // registered as external and CloudStack never owned it. Reporting it would alarm
            // forever on a healthy estate, which is how a monitoring signal gets ignored.
            // It stays visible through getZoneOwnership and listAllOwnership.
            if (!result.allowsDestructive() && result.status() != OwnershipStatus.IMPORTED) {
                problems.add(new OwnershipProblem(
                        new ZoneOwnershipReport(zone.getUuid(), zone.getName(), result)));
            }
        }
        return problems;
    }

    /** Every Technitium zone with its status, for a root operator who asked to see all of them. */
    public List<ZoneOwnershipReport> listAllOwnership() {
        requireRootAdmin("list all zone ownership states");
        final List<ZoneOwnershipReport> reports = new ArrayList<>();
        for (final DnsZoneVO zone : dnsZoneDao.listAll()) {
            final DnsServerVO server = dnsServerDao.findById(zone.getDnsServerId());
            if (isTechnitium(server)) {
                reports.add(new ZoneOwnershipReport(zone.getUuid(), zone.getName(), inspect(zone, server)));
            }
        }
        return reports;
    }

    /**
     * Rotate a zone's ownership key.
     *
     * <p>The order is the invariant. There is no instant at which neither key authorises the row:
     * the new marker is written and proven <i>before</i> the row changes, and the old marker is
     * removed only <i>after</i> the row points at the new key. A crash therefore leaves either
     * "old key authoritative + a stray new marker" or "new key authoritative + a stale old marker",
     * both of which reconcile cleanly. The forbidden state — row and marker disagreeing with
     * nothing valid — is never reachable.
     *
     * <p>The database update is a single short call. No transaction is held across the
     * Technitium HTTP calls in steps 3, 5, 6 or 8.
     */
    @ActionEvent(eventType = "EVENT_DNS_ZONE_OWNERSHIP_ROTATE", eventDescription = "Rotating Technitium DNS zone ownership")
    public void rotateOwnership(final Long zoneId, final String confirmZoneName) {
        final Account caller = requireRootAdmin("rotate zone ownership");
        final GlobalLock lock = GlobalLock.getInternLock(lockName(zoneId));
        if (!lock.lock(60)) {
            lock.releaseRef();
            throw new CloudRuntimeException("Another ownership operation is in progress for zone " + zoneId);
        }
        try {
            // Re-read only after the distributed lock is held. A VO loaded before the lock may
            // carry the key that another management server just retired.
            final DnsZoneVO zone = requireZone(zoneId);
            requireConfirmation(zone, confirmZoneName);
            final DnsServerVO server = requireTechnitiumServer(zone);

            final OwnershipReference oldRef;
            try {
                oldRef = OwnershipReference.parse(zone.getExternalReference());
            } catch (IllegalArgumentException e) {
                throw new InvalidParameterValueException("Zone " + zone.getName()
                        + " has no valid ownership reference; repair or release it instead of rotating.");
            }
            final VerifyResult before = inspect(zone, server);
            if (!before.allowsDestructive()) {
                throw new CloudRuntimeException("Refusing to rotate " + zone.getName()
                        + ": current ownership does not verify (" + before.status() + ").");
            }

            final OwnershipReference newRef = OwnershipReference.fromKey(ZoneOwnership.newKey(OWNERSHIP_RANDOM));
            final String newMarker = ZoneOwnership.marker(newRef, identityOf(server, zone)).encode();
            boolean newMarkerPresent = false;
            try {
                technitiumProvider.addOwnershipMarker(server, zone, newRef);
                newMarkerPresent = technitiumProvider.verifyOwnershipMarker(server, zone, newRef);
                if (!newMarkerPresent) {
                    throw new CloudRuntimeException("The replacement ownership marker did not read back; "
                            + "the previous key remains authoritative.");
                }

                zone.setExternalReference(newRef.encode());
                if (!dnsZoneDao.update(zoneId, zone)) {
                    throw new CloudRuntimeException("CloudStack did not persist the replacement ownership reference; "
                            + "the previous key remains authoritative.");
                }

                final DnsZoneVO reloaded = dnsZoneDao.findById(zoneId);
                if (reloaded == null || !newRef.encode().equals(reloaded.getExternalReference())) {
                    throw new CloudRuntimeException("CloudStack could not verify the persisted ownership-key switch; "
                            + "both DNS markers were retained for recovery.");
                }

                try {
                    technitiumProvider.removeOwnershipMarkerValue(server, reloaded,
                            ZoneOwnership.marker(oldRef, identityOf(server, reloaded)).encode());
                } catch (Exception e) {
                    LOG.warn("technitium: rotation of {} switched to kid {} but the old marker remains; "
                            + "run explicit stale-marker cleanup", reloaded.getName(), newRef.kid());
                }

                final VerifyResult after = inspect(reloaded, server);
                if (!after.allowsDestructive()
                        || !technitiumProvider.verifyOwnershipMarker(server, reloaded, newRef)) {
                    throw new CloudRuntimeException("The persisted replacement ownership key no longer verifies; "
                            + "release remains available and the zone was not deleted.");
                }
                LOG.warn("technitium: rotated ownership of zone {} (kid {} -> {}) by account {}",
                        reloaded.getName(), oldRef.kid(), newRef.kid(), caller.getId());
            } catch (Exception e) {
                // Before the DB switch, a replacement marker is only provisional. Remove it when
                // possible; never remove the old marker in an error path.
                final DnsZoneVO current = dnsZoneDao.findById(zoneId);
                final boolean switched = current != null && newRef.encode().equals(current.getExternalReference());
                if (newMarkerPresent && !switched) {
                    try {
                        technitiumProvider.removeOwnershipMarkerValue(server, zone, newMarker);
                    } catch (Exception cleanupFailure) {
                        LOG.warn("technitium: provisional marker cleanup failed for zone {} (kid {}); "
                                + "the old key remains authoritative", zone.getName(), newRef.kid());
                    }
                }
                if (e instanceof CloudRuntimeException) {
                    throw (CloudRuntimeException)e;
                }
                throw new CloudRuntimeException("Ownership rotation failed; the zone was not deleted.");
            }
        } finally {
            lock.unlock();
            lock.releaseRef();
        }
    }

    /** Identity for one zone, for marker construction. Kept here so the provider stays free of DAOs. */
    private ZoneIdentity identityOf(final DnsServerVO server, final DnsZoneVO zone) {
        return new ZoneIdentity(server.getUuid(), zone.getAccountId(), zone.getName(),
                zone.getType() == null ? "Public" : zone.getType().name(), "PRIMARY");
    }

    /**
     * Account cleanup is report-only in this release. Direct DAO removal bypasses CloudStack's
     * network-map and NIC-detail cleanup and discards the only copy of a zone ownership key.
     * A later durable account-cleanup worker must call the native unmanage path per zone.
     */
    @Override
    public boolean start() {
        try {
            final int orphaned = countOrphanedAccountZoneRows(null);
            if (orphaned > 0) {
                LOG.warn("technitium: startup ownership scan found {} DNS zone row(s) whose account "
                        + "is absent; no row or DNS zone was changed", orphaned);
            }
        } catch (Exception e) {
            LOG.error("technitium: startup ownership scan failed ({}); management server continues",
                    e.getClass().getSimpleName());
        }
        return true;
    }

    /** Read-only orphan count used by startup diagnostics. Never removes a row. */
    private int countOrphanedAccountZoneRows(final Long onlyAccountId) {
        int orphaned = 0;
        for (final DnsZoneVO zone : dnsZoneDao.listAll()) {
            final DnsServerVO server = dnsServerDao.findById(zone.getDnsServerId());
            if (!isTechnitium(server)) {
                continue;
            }
            if (onlyAccountId != null && zone.getAccountId() != onlyAccountId.longValue()) {
                continue;
            }
            if (accountManager.getAccount(zone.getAccountId()) == null) {
                orphaned++;
            }
        }
        return orphaned;
    }

    // ------------------------------------------------------------------ T5: CLAIM — DEFERRED
    //
    // Challenge-based adoption of IMPORTED zones is deferred (see the README roadmap). Its
    // open design questions include the storage decision it exposed (dns_zone_details does
    // not exist; dns_server_details is the pragmatic keyed store), and the refusal cases that must
    // be proven first.
    //
    // Two things must remain true while this is absent:
    //   1. No method here may adopt a zone implicitly. Reconciliation reports and
    //      release/unmanage removes the row — neither grants ownership.
    //   2. An IMPORTED zone must stay visible and releasable. A missing claim path is a gap in
    //      capability, never a lockout.
    //
    // Do not implement claim by deriving a key from anything the caller supplies. The nonce proves
    // control of DNS; the key must come from SecureRandom alone.

    /**
     * Re-create the canonical marker from a valid key already held by CloudStack. This never
     * creates or replaces an external reference, so it cannot adopt an imported zone.
     */
    @ActionEvent(eventType = "EVENT_DNS_ZONE_OWNERSHIP_REPAIR", eventDescription = "Repairing Technitium DNS zone ownership marker")
    public void repairOwnershipMarker(final Long zoneId, final String confirmZoneName) {
        final Account caller = requireRootAdmin("repair a zone ownership marker");
        final GlobalLock lock = GlobalLock.getInternLock(lockName(zoneId));
        if (!lock.lock(60)) {
            lock.releaseRef();
            throw new CloudRuntimeException("Another ownership operation is in progress for zone " + zoneId);
        }
        try {
            final DnsZoneVO zone = requireZone(zoneId);
            requireConfirmation(zone, confirmZoneName);
            final DnsServerVO server = requireTechnitiumServer(zone);
            final OwnershipReference reference;
            try {
                reference = OwnershipReference.parse(zone.getExternalReference());
            } catch (IllegalArgumentException e) {
                throw new InvalidParameterValueException("The CloudStack row has no valid v2 ownership key; "
                        + "repair cannot claim or replace ownership.");
            }
            technitiumProvider.addOwnershipMarker(server, zone, reference);
            if (!technitiumProvider.verifyOwnershipMarker(server, zone, reference)) {
                throw new CloudRuntimeException("The repaired ownership marker did not read back; no database state changed.");
            }
            final int cleaned = technitiumProvider.removeOtherOwnershipMarkerValues(server, zone, reference);
            LOG.warn("technitium: repaired ownership marker for zone {} (kid {}, removed {} stale value(s)) by account {}",
                    zone.getName(), reference.kid(), cleaned, caller.getId());
        } catch (CloudRuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new CloudRuntimeException("Ownership marker repair failed; no database state changed.");
        } finally {
            lock.unlock();
            lock.releaseRef();
        }
    }

    /**
     * Release an association. Owned zones first persist an
     * identity-bound pre-cleanup journal, remove every exact marker value, persist the
     * post-cleanup pending state, prove the reserved name empty, and then use native unmanage.
     * A journal resumes cleanup after a marker or persistence failure; a pending state retries
     * only absence proof plus native unmanage. Imported zones use the row-only native path.
     */
    @ActionEvent(eventType = "EVENT_DNS_ZONE_OWNERSHIP_RELEASE", eventDescription = "Releasing Technitium DNS zone ownership")
    public void releaseOwnership(final Long zoneId, final String confirmZoneName) {
        final Account caller = requireRootAdmin("release zone ownership");
        final ReleaseBoundary boundary = releaseBoundaryOverride == null
                ? new DaoReleaseBoundary() : releaseBoundaryOverride;
        if (!boundary.acquireLock(zoneId)) {
            throw new CloudRuntimeException("Another ownership operation is in progress for zone " + zoneId);
        }
        try {
            final ReleaseRecord record = boundary.load(zoneId);
            if (record == null || record.zoneName() == null) {
                throw new InvalidParameterValueException("The DNS zone for release is missing.");
            }
            if (confirmZoneName == null || !record.zoneName().equals(confirmZoneName.trim())) {
                throw new InvalidParameterValueException("Confirmation name does not match zone '"
                        + record.zoneName() + "'.");
            }
            final ReleasePendingReference state = parseReleaseState(record.externalReference());
            final OwnershipStatus releaseStatus;

            try {
                if (state != null) {
                    if (!state.matches(record.identity())) {
                        throw new CloudRuntimeException("Persisted release state does not match the current DNS zone identity.");
                    }
                    releaseStatus = state.sourceStatus();
                    if (state.isPostCleanupPending()) {
                        OwnershipReleaseSequence.retryPending(new OwnershipReleaseSequence.PendingActions() {
                            @Override
                            public void verifyMarkersAbsent() throws Exception {
                                boundary.verifyMarkersAbsent(record);
                            }

                            @Override
                            public void unmanage() throws Exception {
                                boundary.unmanage(record);
                            }
                        });
                    } else {
                        OwnershipReleaseSequence.resumeJournal(new OwnershipReleaseSequence.Actions() {
                            @Override
                            public void persistJournalState() throws Exception {
                                if (!state.encode().equals(record.externalReference())) {
                                    throw new CloudRuntimeException("Persisted release journal changed during retry.");
                                }
                            }

                            @Override
                            public void removeAndVerifyMarkers() throws Exception {
                                boundary.removeAndVerifyMarkers(record, state);
                            }

                            @Override
                            public void persistCompletionState() throws Exception {
                                boundary.persist(record, state.asPostCleanupPending());
                            }

                            @Override
                            public void verifyMarkersAbsent() throws Exception {
                                boundary.verifyMarkersAbsent(record);
                            }

                            @Override
                            public void unmanage() throws Exception {
                                boundary.unmanage(record);
                            }
                        });
                    }
                } else {
                    releaseStatus = record.externalReference() == null
                            || record.externalReference().trim().isEmpty()
                            ? OwnershipStatus.IMPORTED : boundary.inspect(record).status();
                    if (releaseStatus != OwnershipStatus.IMPORTED
                            && releaseStatus != OwnershipStatus.VALID
                            && releaseStatus != OwnershipStatus.ROTATING) {
                        throw new CloudRuntimeException("technitium: refusing ownership release: "
                                + releaseStatus.refusal());
                    }
                    final OwnershipReleaseSequence.Actions actions;
                    if (releaseStatus == OwnershipStatus.IMPORTED) {
                        actions = new OwnershipReleaseSequence.Actions() {
                            @Override
                            public void persistJournalState() throws Exception { }

                            @Override
                            public void removeAndVerifyMarkers() throws Exception {
                                throw new CloudRuntimeException("imported release must remain row-only");
                            }

                            @Override
                            public void persistCompletionState() throws Exception { }

                            @Override
                            public void verifyMarkersAbsent() throws Exception { }

                            @Override
                            public void unmanage() throws Exception {
                                boundary.unmanage(record);
                            }
                        };
                    } else {
                        final ReleasePendingReference journal = ReleasePendingReference.createJournal(
                                releaseStatus, record.identity(), record.externalReference());
                        actions = new OwnershipReleaseSequence.Actions() {
                            @Override
                            public void persistJournalState() throws Exception {
                                boundary.persist(record, journal);
                            }

                            @Override
                            public void removeAndVerifyMarkers() throws Exception {
                                boundary.removeAndVerifyMarkers(record, journal);
                            }

                            @Override
                            public void persistCompletionState() throws Exception {
                                boundary.persist(record, journal.asPostCleanupPending());
                            }

                            @Override
                            public void verifyMarkersAbsent() throws Exception {
                                boundary.verifyMarkersAbsent(record);
                            }

                            @Override
                            public void unmanage() throws Exception {
                                boundary.unmanage(record);
                            }
                        };
                    }
                    OwnershipReleaseSequence.release(releaseStatus, actions);
                }
            } catch (OwnershipReleaseSequence.ReleaseException e) {
                throw new CloudRuntimeException(e.getMessage());
            }

            if (boundary.rowStillPresent(record)) {
                throw new CloudRuntimeException("CloudStack still reports the released DNS zone as active.");
            }
            LOG.warn("technitium: zone {} released from CloudStack management by account {} (state {})",
                    record.zoneName(), caller.getId(), releaseStatus);
        } catch (Exception e) {
            if (e instanceof CloudRuntimeException) {
                throw (CloudRuntimeException)e;
            }
            throw new CloudRuntimeException("Technitium ownership release failed; no remote zone deletion was attempted.");
        } finally {
            boundary.releaseLock(zoneId);
        }
    }

    /** Production release boundary backed by the CloudStack DAOs and provider. */
    private final class DaoReleaseBoundary implements ReleaseBoundary {
        private DnsZoneVO zone;
        private DnsServerVO server;
        private GlobalLock lock;

        @Override
        public boolean acquireLock(final Long zoneId) {
            lock = GlobalLock.getInternLock(lockName(zoneId));
            if (!lock.lock(60)) {
                lock.releaseRef();
                lock = null;
                return false;
            }
            return true;
        }

        @Override
        public void releaseLock(final Long zoneId) {
            if (lock != null) {
                lock.unlock();
                lock.releaseRef();
                lock = null;
            }
        }

        @Override
        public ReleaseRecord load(final Long zoneId) {
            zone = requireZone(zoneId);
            server = requireTechnitiumServer(zone);
            return new ReleaseRecord(zoneId, zone.getName(), identityOf(server, zone),
                    zone.getExternalReference());
        }

        @Override
        public VerifyResult inspect(final ReleaseRecord record) {
            return technitiumProvider.inspectOwnership(server, zone);
        }

        @Override
        public void persist(final ReleaseRecord record, final ReleasePendingReference state) {
            persistReleaseState(record.zoneId(), zone, state);
            record.setExternalReference(state.encode());
        }

        @Override
        public void removeAndVerifyMarkers(final ReleaseRecord record,
                                           final ReleasePendingReference journal) throws Exception {
            technitiumProvider.removeOwnershipMarkersForRelease(server, zone, journal);
        }

        @Override
        public void verifyMarkersAbsent(final ReleaseRecord record) throws Exception {
            technitiumProvider.verifyOwnershipMarkersAbsent(server, zone);
        }

        @Override
        public void unmanage(final ReleaseRecord record) throws Exception {
            nativeUnmanage(record.zoneId());
        }

        @Override
        public boolean rowStillPresent(final ReleaseRecord record) {
            return dnsZoneDao.findById(record.zoneId()) != null;
        }
    }

    private void nativeUnmanage(final Long zoneId) throws Exception {
        if (!dnsProviderManager.deleteDnsZone(zoneId, true)) {
            throw new CloudRuntimeException("CloudStack did not release the DNS zone.");
        }
    }

    /** Persist a release phase and read it back before any next side effect. */
    private void persistReleaseState(final Long zoneId, final DnsZoneVO zone,
                                     final ReleasePendingReference state) {
        zone.setExternalReference(state.encode());
        if (!dnsZoneDao.update(zoneId, zone)) {
            throw new CloudRuntimeException("CloudStack did not persist the release state.");
        }
        final DnsZoneVO reloaded = dnsZoneDao.findById(zoneId);
        if (reloaded == null || !state.encode().equals(reloaded.getExternalReference())) {
            throw new CloudRuntimeException("CloudStack could not verify the persisted release state.");
        }
    }

    private ReleasePendingReference parseReleaseState(final String externalReference) {
        if (!ReleasePendingReference.isEncodedState(externalReference)) {
            return null;
        }
        try {
            return ReleasePendingReference.parse(externalReference);
        } catch (IllegalArgumentException e) {
            throw new CloudRuntimeException("The persisted release state is invalid; refusing release retry.");
        }
    }

    private VerifyResult inspect(final DnsZoneVO zone, final DnsServerVO server) {
        return technitiumProvider.inspectOwnership(server, zone);
    }

    private DnsZoneVO requireAccessibleZone(final Long zoneId) {
        final DnsZoneVO zone = requireZone(zoneId);
        checkCallerAccess(zone);
        return zone;
    }

    private DnsZoneVO requireZone(final Long zoneId) {
        if (zoneId == null) {
            throw new InvalidParameterValueException("DNS zone id is required.");
        }
        final DnsZoneVO zone = dnsZoneDao.findById(zoneId);
        if (zone == null) {
            throw new InvalidParameterValueException("No such DNS zone: " + zoneId);
        }
        return zone;
    }

    private void checkCallerAccess(final DnsZoneVO zone) {
        final Account caller = CallContext.current().getCallingAccount();
        if (caller == null) {
            throw new InvalidParameterValueException("No calling account is available.");
        }
        accountManager.checkAccess(caller, null, true, zone);
    }

    private Account requireRootAdmin(final String operation) {
        if (releaseAuthorizationOverride != null) {
            return releaseAuthorizationOverride.requireRootAdmin(operation);
        }
        final Account caller = CallContext.current().getCallingAccount();
        if (caller == null || !accountManager.isRootAdmin(caller.getId())) {
            throw new PermissionDeniedException("Only a root administrator may " + operation + ".");
        }
        return caller;
    }

    private DnsServerVO requireTechnitiumServer(final DnsZoneVO zone) {
        final DnsServerVO server = dnsServerDao.findById(zone.getDnsServerId());
        if (server == null) {
            throw new InvalidParameterValueException("The DNS server for this zone is missing.");
        }
        if (!isTechnitium(server)) {
            throw new InvalidParameterValueException("This ownership API applies only to Technitium DNS zones.");
        }
        if (server.getPublicServer()) {
            throw new InvalidParameterValueException("Public Technitium DNS servers are not supported.");
        }
        return server;
    }

    private static boolean isTechnitium(final DnsServerVO server) {
        return server != null && DnsProviderType.Technitium.equals(server.getProviderType());
    }

    private static void requireConfirmation(final DnsZoneVO zone, final String confirmZoneName) {
        if (confirmZoneName == null || !zone.getName().equals(confirmZoneName.trim())) {
            throw new InvalidParameterValueException("Confirmation name does not match zone '"
                    + zone.getName() + "'.");
        }
    }

    private static String lockName(final Long zoneId) {
        return "technitium-zone-ownership-" + zoneId;
    }
}
