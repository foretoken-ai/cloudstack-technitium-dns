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

import static com.cloud.event.EventTypes.EVENT_NIC_CREATE;
import static com.cloud.event.EventTypes.EVENT_NIC_DELETE;
import static com.cloud.event.EventTypes.EVENT_NIC_UPDATE;
import static com.cloud.event.EventTypes.EVENT_VM_UPDATE;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import javax.inject.Inject;
import javax.naming.ConfigurationException;

import org.apache.cloudstack.api.ApiCommandResourceType;
import org.apache.cloudstack.api.ApiConstants;
import org.apache.cloudstack.api.command.user.dns.AddDnsServerCmd;
import org.apache.cloudstack.api.command.user.dns.AssociateDnsZoneToNetworkCmd;
import org.apache.cloudstack.api.command.user.dns.CreateDnsRecordCmd;
import org.apache.cloudstack.api.command.user.dns.CreateDnsZoneCmd;
import org.apache.cloudstack.api.command.user.dns.DeleteDnsRecordCmd;
import org.apache.cloudstack.api.command.user.dns.DeleteDnsServerCmd;
import org.apache.cloudstack.api.command.user.dns.DeleteDnsZoneCmd;
import org.apache.cloudstack.api.command.user.dns.DisassociateDnsZoneFromNetworkCmd;
import org.apache.cloudstack.api.command.user.dns.ListDnsProvidersCmd;
import org.apache.cloudstack.api.command.user.dns.ListDnsRecordsCmd;
import org.apache.cloudstack.api.command.user.dns.ListDnsServersCmd;
import org.apache.cloudstack.api.command.user.dns.ListDnsZonesCmd;
import org.apache.cloudstack.api.command.user.dns.UpdateDnsServerCmd;
import org.apache.cloudstack.api.command.user.dns.UpdateDnsZoneCmd;
import org.apache.cloudstack.api.response.DnsRecordResponse;
import org.apache.cloudstack.api.response.DnsServerResponse;
import org.apache.cloudstack.api.response.DnsZoneNetworkMapResponse;
import org.apache.cloudstack.api.response.DnsZoneResponse;
import org.apache.cloudstack.api.response.ListResponse;
import org.apache.cloudstack.context.CallContext;
import org.apache.cloudstack.network.BgpPeer;
import org.apache.cloudstack.network.RoutedIpv4Manager;
import org.apache.cloudstack.dns.dao.DnsServerDao;
import org.apache.cloudstack.dns.dao.DnsServerDetailsDao;
import org.apache.cloudstack.dns.dao.DnsServerJoinDao;
import org.apache.cloudstack.dns.dao.DnsZoneDao;
import org.apache.cloudstack.dns.dao.DnsZoneJoinDao;
import org.apache.cloudstack.dns.dao.DnsZoneNetworkMapDao;
import org.apache.cloudstack.dns.dao.NicDnsJoinDao;
import org.apache.cloudstack.dns.exception.DnsConflictException;
import org.apache.cloudstack.dns.exception.DnsNotFoundException;
import org.apache.cloudstack.dns.exception.DnsProviderException;
import org.apache.cloudstack.dns.exception.DnsTransportException;
import org.apache.cloudstack.dns.vo.DnsServerJoinVO;
import org.apache.cloudstack.dns.vo.DnsServerVO;
import org.apache.cloudstack.dns.vo.DnsZoneJoinVO;
import org.apache.cloudstack.dns.vo.DnsZoneNetworkMapVO;
import org.apache.cloudstack.dns.vo.DnsZoneVO;
import org.apache.cloudstack.dns.vo.NicDnsJoinVO;
import org.apache.cloudstack.framework.messagebus.MessageBus;
import org.apache.cloudstack.framework.messagebus.MessageSubscriber;
import org.apache.commons.collections.CollectionUtils;
import org.apache.commons.collections.MapUtils;
import org.apache.commons.lang3.BooleanUtils;
import org.springframework.stereotype.Component;

import com.cloud.bgp.BGPService;
import com.cloud.domain.Domain;
import com.cloud.domain.dao.DomainDao;
import com.cloud.event.ActionEvent;
import com.cloud.event.ActionEventUtils;
import com.cloud.event.EventTypes;
import com.cloud.exception.InvalidParameterValueException;
import com.cloud.exception.PermissionDeniedException;
import com.cloud.network.NetworkService;
import com.cloud.network.dao.NetworkDao;
import com.cloud.network.dao.NetworkVO;
import com.cloud.network.vpc.Vpc;
import com.cloud.network.vpc.dao.VpcDao;
import com.cloud.user.Account;
import com.cloud.user.AccountManager;
import com.cloud.user.User;
import com.cloud.user.dao.AccountDao;
import com.cloud.utils.Pair;
import com.cloud.utils.StringUtils;
import com.cloud.utils.UriUtils;
import com.cloud.utils.component.ManagerBase;
import com.cloud.utils.component.PluggableService;
import com.cloud.utils.db.EntityManager;
import com.cloud.utils.db.Filter;
import com.cloud.utils.db.Transaction;
import com.cloud.utils.db.TransactionCallback;
import com.cloud.utils.db.TransactionCallbackWithExceptionNoReturn;
import com.cloud.utils.db.TransactionStatus;
import com.cloud.utils.exception.CloudRuntimeException;
import com.cloud.vm.Nic;
import com.cloud.vm.VMInstanceVO;
import com.cloud.vm.VirtualMachine;
import com.cloud.vm.VirtualMachineManager;
import com.cloud.vm.dao.NicDetailsDao;
import com.cloud.vm.dao.NicSecondaryIpDao;
import com.cloud.vm.dao.NicSecondaryIpVO;
import com.cloud.vm.dao.VMInstanceDao;

@Component
public class DnsProviderManagerImpl extends ManagerBase implements DnsProviderManager, PluggableService {
    static final String DNS_PROVISION_PROFILE_REFUSED = "DNS_PROVISION_PROFILE_REFUSED";
    static final String DNS_PROVISION_CATALOG_UNAVAILABLE = "DNS_PROVISION_CATALOG_UNAVAILABLE";
    static final String DNS_PROVISION_CREATE_FAILED = "DNS_PROVISION_CREATE_FAILED";
    static final String DNS_PROVISION_MEMBERSHIP_FAILED = "DNS_PROVISION_MEMBERSHIP_FAILED";
    static final String DNS_PROVISION_OWNERSHIP_FAILED = "DNS_PROVISION_OWNERSHIP_FAILED";
    static final String DNS_PROVISION_AUTHORITY_FAILED = "DNS_PROVISION_AUTHORITY_FAILED";
    static final String DNS_PROVISION_TRANSPORT_FAILED = "DNS_PROVISION_TRANSPORT_FAILED";
    static final String DNS_PROVISION_ALLOCATION_FAILED = "DNS_PROVISION_ALLOCATION_FAILED";

    private static final Set<String> PROVISIONING_STAGE_CODES = Set.of(
            DNS_PROVISION_PROFILE_REFUSED,
            DNS_PROVISION_CATALOG_UNAVAILABLE,
            DNS_PROVISION_CREATE_FAILED,
            DNS_PROVISION_MEMBERSHIP_FAILED,
            DNS_PROVISION_OWNERSHIP_FAILED,
            DNS_PROVISION_AUTHORITY_FAILED,
            DNS_PROVISION_TRANSPORT_FAILED,
            DNS_PROVISION_ALLOCATION_FAILED);

    static String classifyProvisioningFailure(final Throwable failure) {
        if (failure instanceof DnsTransportException) {
            return DNS_PROVISION_TRANSPORT_FAILED;
        }
        if (failure instanceof DnsConflictException) {
            return DNS_PROVISION_CREATE_FAILED;
        }
        final String message = failure == null ? null : failure.getMessage();
        return PROVISIONING_STAGE_CODES.contains(message) ? message : DNS_PROVISION_CREATE_FAILED;
    }

    static String allocationFailureCode() {
        return DNS_PROVISION_ALLOCATION_FAILED;
    }

    List<DnsProvider> dnsProviders;
    @Inject
    AccountManager accountMgr;
    @Inject
    DnsServerDao dnsServerDao;
    @Inject
    DnsZoneDao dnsZoneDao;
    @Inject
    NetworkDao networkDao;
    @Inject
    DnsZoneNetworkMapDao dnsZoneNetworkMapDao;
    @Inject
    DomainDao domainDao;
    @Inject
    DnsZoneJoinDao dnsZoneJoinDao;
    @Inject
    DnsServerJoinDao dnsServerJoinDao;
    @Inject
    AccountDao accountDao;
    @Inject
    NicDetailsDao nicDetailsDao;
    @Inject
    MessageBus messageBus;
    @Inject
    VMInstanceDao vmInstanceDao;
    @Inject
    NicDnsJoinDao nicDnsJoinDao;
    @Inject
    DnsServerDetailsDao dnsServerDetailsDao;
    @Inject
    NicSecondaryIpDao nicSecondaryIpDao;
    @Inject
    BGPService bgpService;
    @Inject
    VpcDao vpcDao;
    @Inject
    RoutedIpv4Manager routedIpv4Manager;
    @Inject
    EntityManager entityManager;

    private static final Set<VirtualMachine.State> VM_ALLOWED_STATES = EnumSet.of(VirtualMachine.State.Running, VirtualMachine.State.Stopped);

    /**
     * Opt-in: publish secondary NIC addresses as additional A/AAAA values for the VM's record.
     * Default (absent or any other value) keeps one address per NIC, which is the historical
     * behaviour. CloudStack announces secondary-IP assigns and releases on the message bus
     * ({@code Message.AssignNicSecondaryIp.Event} / {@code Message.ReleaseNicSecondaryIp.Event});
     * it does NOT emit NIC_LIFECYCLE for them, so this switch is only useful together with the
     * subscription added beside NIC_LIFECYCLE.
     */
    static final String DETAIL_SECONDARY_IPS = "technitium.secondary.ips";

    private DnsProvider getProviderByType(DnsProviderType type) {
        if (type == null) {
            throw new CloudRuntimeException("Provider type cannot be null");
        }
        for (DnsProvider provider : dnsProviders) {
            if (provider.getProviderType() == type) {
                return provider;
            }
        }
        throw new CloudRuntimeException("No plugin found for DNS provider type: " + type);
    }

    /**
     * Rejects a DNS provider URL that resolves to an illegal address before any provider client
     * is given the chance to connect to it. See {@link UriUtils#validateUrl(String)} for the exact rules
     * enforced (including the requirement that the URL declares an {@code http}/{@code https} scheme).
     *
     * @throws InvalidParameterValueException if the URL is blank, fails validation
     */
    private void validateDnsServerUrl(String trimmedUrl) {
        if (StringUtils.isBlank(trimmedUrl)) {
            throw new InvalidParameterValueException("URL cannot be blank.");
        }
        try {
            UriUtils.validateUrl(trimmedUrl);
        } catch (IllegalArgumentException e) {
            throw new InvalidParameterValueException(e.getMessage());
        }
    }

    @Override
    @ActionEvent(eventType = EventTypes.EVENT_DNS_SERVER_ADD, eventDescription = "Adding a DNS Server")
    public DnsServer addDnsServer(AddDnsServerCmd cmd) {
        Account caller = CallContext.current().getCallingAccount();
        enforceRootAdminOnly(caller.getId());

        String dnsUrl = StringUtils.trim(cmd.getUrl());
        validateDnsServerUrl(dnsUrl);
        DnsServer existing = dnsServerDao.findByUrlAndAccount(dnsUrl, caller.getId());
        if (existing != null) {
            throw new InvalidParameterValueException(
                    "This Account already has a DNS server integration for URL: " + dnsUrl);
        }

        boolean isDnsPublic = cmd.isPublic();
        String publicDomainSuffix = cmd.getPublicDomainSuffix();
        if (!accountMgr.isRootAdmin(caller.getId()) && !accountMgr.isDomainAdmin(caller.getId())) {
            logger.info("Only root admin and domain admin users are allowed to configure a public DNS server");
            isDnsPublic = false;
            publicDomainSuffix = null;
        }

        if (StringUtils.isNotBlank(publicDomainSuffix)) {
            publicDomainSuffix = DnsProviderUtil.normalizeDomainForDb(publicDomainSuffix);
        }

        if (isDnsPublic && StringUtils.isBlank(publicDomainSuffix)) {
            throw new InvalidParameterValueException("A public DNS server requires a public domain suffix so that " +
                    "DNS zones created by other accounts are contained under it.");
        }

        DnsProviderType type = cmd.getProvider();
        DnsServerVO server = new DnsServerVO(cmd.getName(), dnsUrl, cmd.getPort(), type,
                cmd.getDnsUserName(), cmd.getDnsApiKey(), isDnsPublic, publicDomainSuffix, cmd.getNameServers(),
                caller.getAccountId(), caller.getDomainId());

        if (MapUtils.isNotEmpty(cmd.getDetails())) {
            server.setDetails(cmd.getDetails());
        }

        try {
            DnsProvider provider = getProviderByType(type);
            provider.validateAndResolveServer(server);
            return dnsServerDao.persist(server);
        } catch (Exception ex) {
            logger.error("Failed to validate DNS server", ex);
            throw new CloudRuntimeException("Failed to validate DNS server");
        }
    }

    @Override
    public ListResponse<DnsServerResponse> listDnsServers(ListDnsServersCmd cmd) {
        Pair<List<DnsServerVO>, Integer> result = searchForDnsServerInternal(cmd);
        ListResponse<DnsServerResponse> response = new ListResponse<>();
        if (result == null) {
            return response;
        }
        List<String> serverIds = new ArrayList<>();
        for (DnsServer server : result.first()) {
            serverIds.add(server.getUuid());
        }
        List<DnsServerJoinVO> joinResult = dnsServerJoinDao.listByUuids(serverIds);
        List<DnsServerResponse> serverResponses = new ArrayList<>();
        for (DnsServerJoinVO server : joinResult) {
            serverResponses.add(createDnsServerResponse(server));
        }
        response.setResponses(serverResponses, result.second());
        return response;
    }

    private Pair<List<DnsServerVO>, Integer> searchForDnsServerInternal(ListDnsServersCmd cmd) {
        Account caller = CallContext.current().getCallingAccount();
        Set<Long> parentDomainIds = domainDao.getDomainParentIds(caller.getDomainId());
        Filter searchFilter = new Filter(DnsServerVO.class, ApiConstants.ID, true, cmd.getStartIndex(), cmd.getPageSizeVal());
        return dnsServerDao.searchDnsServer(cmd.getId(), caller.getAccountId(), parentDomainIds, cmd.getProviderType(), cmd.getKeyword(), searchFilter);
    }

    @Override
    @ActionEvent(eventType = EventTypes.EVENT_DNS_SERVER_UPDATE, eventDescription = "Updating DNS Server")
    public DnsServer updateDnsServer(UpdateDnsServerCmd cmd) {
        Long dnsServerId = cmd.getId();
        DnsServerVO dnsServer = dnsServerDao.findById(dnsServerId);
        if (dnsServer == null) {
            throw new InvalidParameterValueException(String.format("DNS server with ID: %s not found.", dnsServerId));
        }

        Account caller = CallContext.current().getCallingAccount();
        enforceRootAdminOnly(caller.getId());

        if (DnsProviderType.Technitium.equals(dnsServer.getProviderType())
                && (BooleanUtils.isTrue(cmd.isPublic())
                        || (dnsServer.getPublicServer() && cmd.isPublic() == null))) {
            throw new InvalidParameterValueException(
                    "Technitium DNS servers must remain private; set ispublic=false before updating this row.");
        }

        accountMgr.checkAccess(caller, null, true, dnsServer);

        boolean validationRequired = false;
        String originalUrl = dnsServer.getUrl();
        String originalKey = dnsServer.getDnsApiKey();

        if (cmd.getName() != null) {
            dnsServer.setName(cmd.getName());
        }

        if (StringUtils.isNotBlank(cmd.getUrl())) {
            String dnsUrl = StringUtils.trim(cmd.getUrl());
            if (!dnsUrl.equals(originalUrl)) {
                validateDnsServerUrl(dnsUrl);
                DnsServer duplicate = dnsServerDao.findByUrlAndAccount(dnsUrl, dnsServer.getAccountId());
                if (duplicate != null && duplicate.getId() != dnsServer.getId()) {
                    throw new InvalidParameterValueException("Another DNS server with this URL already exists.");
                }
                dnsServer.setUrl(dnsUrl);
                validationRequired = true;
            }
        }

        if (cmd.getDnsApiKey() != null && !cmd.getDnsApiKey().equals(originalKey)) {
            dnsServer.setDnsApiKey(cmd.getDnsApiKey());
            validationRequired = true;
        }

        if (cmd.getPort() != null && !Objects.equals(cmd.getPort(), dnsServer.getPort())) {
            dnsServer.setPort(cmd.getPort());
            validationRequired = true;
        }
        if (accountMgr.isRootAdmin(caller.getId()) || accountMgr.isDomainAdmin(caller.getId())) {
            if (cmd.isPublic() != null) {
                boolean isPublic = BooleanUtils.isTrue(cmd.isPublic());

                String publicDomainSuffix = null;
                if (isPublic) {
                    if (StringUtils.isNotBlank(cmd.getPublicDomainSuffix())) {
                        publicDomainSuffix = DnsProviderUtil.normalizeDomainForDb(cmd.getPublicDomainSuffix());
                    } else {
                        publicDomainSuffix = dnsServer.getPublicDomainSuffix();
                    }
                    if (StringUtils.isBlank(publicDomainSuffix)) {
                        throw new InvalidParameterValueException("A public DNS server requires a public domain " +
                                "suffix so that DNS zones created by other accounts are contained under it.");
                    }
                }
                dnsServer.setPublicServer(isPublic);
                dnsServer.setPublicDomainSuffix(publicDomainSuffix);
            }
        }

        if (cmd.getNameServers() != null) {
            dnsServer.setNameServers(cmd.getNameServers());
        }
        if (cmd.getState() != null) {
            dnsServer.setState(cmd.getState());
        }

        if (validationRequired) {
            DnsProvider provider = getProviderByType(dnsServer.getProviderType());
            try {
                provider.validate(dnsServer);
            } catch (Exception ex) {
                logger.error("Validation failed for DNS server", ex);
                throw new InvalidParameterValueException("Validation failed for DNS server");
            }
        }

        boolean updateStatus = dnsServerDao.update(dnsServerId, dnsServer);
        if (!updateStatus) {
            // MySQL reports 0 rows affected when every column already holds the supplied value.
            // A details-only update legitimately changes no column, so this is a NO-OP, not a
            // failure. The previous code threw here, which made updateDnsServer unusable for the
            // one thing it was extended to do. Confirm the row still exists before continuing;
            // if it does not, this IS a failure and must throw.
            if (dnsServerDao.findById(dnsServerId) == null) {
                throw new CloudRuntimeException(String.format("Unable to update DNS server: %s", dnsServer.getName()));
            }
            logger.debug("updateDnsServer: no column changed for {}; applying details only", dnsServer.getName());
        }

        // LOCAL PATCH (foretoken, 2026-11-01): apply `details` AFTER the row update succeeds.
        // Ordering matters: an earlier attempt saved details first and then reassigned the VO to a
        // freshly reloaded instance before calling update(), which made update() return false and
        // the whole call fail with a 530. Details are a side table; the server row is the subject.
        if (cmd.getDetails() != null && !cmd.getDetails().isEmpty()) {
            Map<String, String> merged = new HashMap<>();
            if (dnsServer.getDetails() != null) {
                merged.putAll(dnsServer.getDetails());
            }
            for (Map.Entry<String, String> e : cmd.getDetails().entrySet()) {
                if (StringUtils.isBlank(e.getKey())) {
                    throw new InvalidParameterValueException("DNS server detail keys must not be blank.");
                }
                if (e.getKey().length() > 255 || (e.getValue() != null && e.getValue().length() > 255)) {
                    throw new InvalidParameterValueException("DNS server detail keys and values must not exceed 255 characters.");
                }
                merged.put(e.getKey(), e.getValue());
            }
            // An empty value clears the setting rather than storing "" which reads back as a
            // configured-but-empty control.
            merged.values().removeIf(v -> v == null || v.isEmpty());
            dnsServer.setDetails(merged);
            dnsServerDao.saveDetails(dnsServer);

            DnsServerVO reloaded = dnsServerDao.findById(dnsServerId);
            for (Map.Entry<String, String> submitted : cmd.getDetails().entrySet()) {
                final String got = reloaded == null ? null : reloaded.getDetail(submitted.getKey());
                final String wanted = submitted.getValue();
                if (wanted == null || wanted.isEmpty()) {
                    if (got != null) {
                        throw new CloudRuntimeException("DNS server detail '" + submitted.getKey() + "' was not cleared.");
                    }
                } else if (!wanted.equals(got)) {
                    throw new CloudRuntimeException("DNS server detail '" + submitted.getKey() + "' did not persist exactly.");
                }
            }
        }

        return dnsServerDao.findById(dnsServerId);
    }

    @Override
    @ActionEvent(eventType = EventTypes.EVENT_DNS_SERVER_DELETE, eventDescription = "Deleting DNS Server")
    public boolean deleteDnsServer(DeleteDnsServerCmd cmd) {
        Long dnsServerId = cmd.getId();
        DnsServerVO dnsServer = dnsServerDao.findById(dnsServerId);
        if (dnsServer == null) {
            throw new InvalidParameterValueException(String.format("DNS server with ID: %s not found.", dnsServerId));
        }
        Account caller = CallContext.current().getCallingAccount();
        enforceRootAdminOnly(caller.getId());
        accountMgr.checkAccess(caller, null, true, dnsServer);
        if (cmd.getCleanup()) {
            final List<Long> dnsZoneIds = dnsZoneDao.findDnsZoneIdsByServerId(dnsServerId);
            for (Long dnsZoneId : dnsZoneIds) {
                try {
                    deleteDnsZone(dnsZoneId, cmd.isUnmanage());
                } catch (Exception ex) {
                    logger.error("Refusing to delete DNS server {} because zone {} cleanup failed",
                            dnsServer.getName(), dnsZoneId, ex);
                    throw new CloudRuntimeException("DNS server deletion stopped because an associated zone could not be cleaned safely.");
                }
            }
        }
        return dnsServerDao.remove(dnsServerId);
    }

    @Override
    @ActionEvent(eventType = EventTypes.EVENT_DNS_ZONE_DELETE, eventDescription = "Deleting DNS Zone")
    public boolean deleteDnsZone(Long zoneId, boolean retainInProvider) {
        final DnsZoneVO dnsZone = dnsZoneDao.findById(zoneId);
        if (dnsZone == null) {
            throw new InvalidParameterValueException("DNS zone not found for the given ID.");
        }
        final String dnsZoneName = dnsZone.getName();
        final Account caller = CallContext.current().getCallingAccount();
        accountMgr.checkAccess(caller, null, true, dnsZone);

        // Provider I/O must not run inside the database cleanup transaction. A DNS timeout must
        // not extend CloudStack row locks, and a later DB rollback cannot undo a remote mutation.
        if (!retainInProvider) {
            try {
                final DnsServerVO server = dnsServerDao.findById(dnsZone.getDnsServerId());
                if (server == null) {
                    throw new CloudRuntimeException(String.format("The DNS server not found for DNS zone: %s", dnsZoneName));
                }
                final DnsProvider provider = getProviderByType(server.getProviderType());
                provider.deleteZone(server, dnsZone);
                logger.debug("Deleted DNS zone: {} from provider", dnsZoneName);
            } catch (DnsNotFoundException ex) {
                logger.warn("DNS zone: {} is not present in the provider, proceeding with cleanup", dnsZoneName);
            } catch (Exception ex) {
                logger.error("Failed to delete DNS zone from provider", ex);
                throw new CloudRuntimeException(String.format("Failed to delete DNS zone: %s.", dnsZoneName));
            }
        }

        final boolean dbResult = Transaction.execute((TransactionCallback<Boolean>) status -> {
            final DnsZoneNetworkMapVO networkMapVO = dnsZoneNetworkMapDao.findByZoneId(zoneId);
            if (networkMapVO != null) {
                final List<NicDnsJoinVO> nicDnsJoinVOS = nicDnsJoinDao.listByZoneId(zoneId);
                if (CollectionUtils.isNotEmpty(nicDnsJoinVOS)) {
                    final Set<Long> nicIds = nicDnsJoinVOS.stream().map(NicDnsJoinVO::getId).collect(Collectors.toSet());
                    nicDetailsDao.removeDetailsForNicIds(ApiConstants.NIC_DNS_NAME, nicIds);
                }
                dnsZoneNetworkMapDao.removeNetworkMappingByZoneId(zoneId);
            }
            return dnsZoneDao.remove(zoneId);
        });
        if (!dbResult) {
            logger.error("Failed to remove DNS zone {} from DB after provider deletion", dnsZoneName);
        }
        return dbResult;
    }

    @Override
    @ActionEvent(eventType = EventTypes.EVENT_DNS_ZONE_UPDATE, eventDescription = "Updating DNS Zone")
    public DnsZone updateDnsZone(UpdateDnsZoneCmd cmd) {
        DnsZoneVO dnsZone = dnsZoneDao.findById(cmd.getId());
        if (dnsZone == null) {
            throw new InvalidParameterValueException("DNS zone not found.");
        }
        Account caller = CallContext.current().getCallingAccount();
        accountMgr.checkAccess(caller, null, true, dnsZone);
        boolean updated = false;
        if (cmd.getDescription() != null) {
            dnsZone.setDescription(cmd.getDescription());
            updated = true;
        }

        if (updated) {
            DnsServerVO server = dnsServerDao.findById(dnsZone.getDnsServerId());
            if (server == null) {
                throw new CloudRuntimeException("The underlying DNS server for this DNS zone is missing.");
            }
            try {
                DnsProvider provider = getProviderByType(server.getProviderType());
                provider.updateZone(server, dnsZone);
                dnsZoneDao.update(dnsZone.getId(), dnsZone);
            } catch (Exception ex) {
                logger.error("Failed to update DNS zone: {} on DNS server: {}", dnsZone.getName(), server.getName(), ex);
                throw new CloudRuntimeException("Failed to update DNS zone: " + dnsZone.getName());
            }
        }
        return dnsZone;
    }

    @Override
    public ListResponse<DnsZoneResponse> listDnsZones(ListDnsZonesCmd cmd) {
        Pair<List<DnsZoneVO>, Integer> result = searchForDnsZonesInternal(cmd);
        List<String> zoneIds = new ArrayList<>();
        for (DnsZoneVO zone : result.first()) {
            zoneIds.add(zone.getUuid());
        }
        List<DnsZoneJoinVO> zoneJoinVos = dnsZoneJoinDao.listByUuids(zoneIds);
        List<DnsZoneResponse> zoneResponses = new ArrayList<>();
        for (DnsZoneJoinVO zoneJoin: zoneJoinVos) {
            zoneResponses.add(createDnsZoneResponse(zoneJoin));
        }
        ListResponse<DnsZoneResponse> response = new ListResponse<>();
        response.setResponses(zoneResponses, result.second());
        return response;
    }

    private Pair<List<DnsZoneVO>, Integer> searchForDnsZonesInternal(ListDnsZonesCmd cmd) {
        if (cmd.getId() != null) {
            DnsZone dnsZone = dnsZoneDao.findById(cmd.getId());
            if (dnsZone == null) {
                throw new InvalidParameterValueException("DNS zone not found for the given ID");
            }
        }
        Account caller = CallContext.current().getCallingAccount();
        if (cmd.getDnsServerId() != null) {
            DnsServer dnsServer = dnsServerDao.findById(cmd.getDnsServerId());
            if (dnsServer == null) {
                throw new InvalidParameterValueException("DNS server not found for the provided ID");
            }
            accountMgr.checkAccess(caller, null, true, dnsServer);
        }
        List<Long> ownDnsServerIds = dnsServerDao.listDnsServerIdsByAccountId(caller.getAccountId());
        String keyword = cmd.getKeyword();
        if (cmd.getName() != null) {
            keyword = cmd.getName();
        }
        Filter searchFilter = new Filter(DnsZoneVO.class, ApiConstants.ID, true, cmd.getStartIndex(), cmd.getPageSizeVal());
        return dnsZoneDao.searchZones(cmd.getId(), caller.getAccountId(), ownDnsServerIds, cmd.getDnsServerId(), keyword, searchFilter);
    }

    @Override
    @ActionEvent(eventType = EventTypes.EVENT_DNS_RECORD_CREATE, eventDescription = "Creating DNS Record")
    public DnsRecordResponse createDnsRecord(CreateDnsRecordCmd cmd) {
        String recordName = StringUtils.trimToEmpty(cmd.getName()).toLowerCase();
        if (StringUtils.isBlank(recordName)) {
            throw new InvalidParameterValueException("Empty DNS record name is not allowed");
        }
        DnsZoneVO dnsZone = dnsZoneDao.findById(cmd.getDnsZoneId());
        if (dnsZone == null) {
            throw new InvalidParameterValueException("DNS zone not found.");
        }
        Account caller = CallContext.current().getCallingAccount();
        accountMgr.checkAccess(caller, null, true, dnsZone);
        DnsServerVO server = dnsServerDao.findById(dnsZone.getDnsServerId());
        if (server == null) {
            throw new CloudRuntimeException("The underlying DNS server for this DNS zone is missing.");
        }
        try {
            DnsRecord.RecordType type = cmd.getType();
            DnsProvider provider = getProviderByType(server.getProviderType());
            if (provider.dnsRecordExists(server, dnsZone, recordName, type.name())) {
                throw new CloudRuntimeException(String.format(
                        "DNS record '%s' of type '%s' already exists in DNS zone '%s' (provider: %s). Overwriting is not permitted.",
                        recordName, type.name(), dnsZone.getName(), provider.getName()
                ));
            }

            List<String> normalizedContents = cmd.getContents().stream()
                    .map(value -> DnsProviderUtil.normalizeDnsRecordValue(value, type)).collect(Collectors.toList());
            DnsRecord record = new DnsRecord(recordName, type, normalizedContents, cmd.getTtl());

            String normalizedRecordName = provider.addRecord(server, dnsZone, record);
            record.setName(normalizedRecordName);
            return createDnsRecordResponse(record);
        } catch (Exception ex) {
            logger.error("Failed to add DNS record via provider", ex);
            throw new CloudRuntimeException(String.format("Failed to add DNS record: %s", recordName));
        }
    }

    @Override
    @ActionEvent(eventType = EventTypes.EVENT_DNS_RECORD_DELETE, eventDescription = "Deleting DNS Record")
    public boolean deleteDnsRecord(DeleteDnsRecordCmd cmd) {
        DnsZoneVO dnsZone = dnsZoneDao.findById(cmd.getDnsZoneId());
        if (dnsZone == null) {
            throw new InvalidParameterValueException("DNS zone not found.");
        }
        Account caller = CallContext.current().getCallingAccount();
        accountMgr.checkAccess(caller, null, true, dnsZone);
        DnsServerVO server = dnsServerDao.findById(dnsZone.getDnsServerId());
        if (server == null) {
            throw new CloudRuntimeException("The underlying DNS server for this DNS Record is missing.");
        }
        DnsRecord.RecordType recordType = cmd.getType();
        try {
            DnsRecord record = new DnsRecord();
            record.setName(cmd.getName());
            record.setType(recordType);
            DnsProvider provider = getProviderByType(server.getProviderType());
            String deletedDnsRecord = provider.deleteRecord(server, dnsZone, record);
            return deletedDnsRecord != null;
        } catch (Exception ex) {
            logger.error("Failed to delete DNS record via provider", ex);
            throw new CloudRuntimeException(String.format("Failed to delete DNS record: %s", cmd.getName()));
        }
    }

    @Override
    public ListResponse<DnsRecordResponse> listDnsRecords(ListDnsRecordsCmd cmd) {
        DnsZoneVO zone = dnsZoneDao.findById(cmd.getDnsZoneId());
        if (zone == null) {
            throw new InvalidParameterValueException("DNS zone not found for the given ID.");
        }
        Account caller = CallContext.current().getCallingAccount();
        accountMgr.checkAccess(caller, null, true, zone);
        DnsServerVO server = dnsServerDao.findById(zone.getDnsServerId());
        if (server == null) {
            throw new CloudRuntimeException("The underlying DNS server for this DNS zone is missing.");
        }
        try {
            DnsProvider provider = getProviderByType(server.getProviderType());
            List<DnsRecord> records = provider.listRecords(server, zone);
            List<DnsRecordResponse> responses = new ArrayList<>();
            for (DnsRecord record : records) {
                responses.add(createDnsRecordResponse(record));
            }

            ListResponse<DnsRecordResponse> listResponse = new ListResponse<>();
            listResponse.setResponses(responses, responses.size());
            return listResponse;
        } catch (DnsNotFoundException ex) {
            logger.error("DNS zone is not found", ex);
            throw new CloudRuntimeException("DNS zone is not found, please register it first");
        } catch (Exception ex) {
            logger.error("Failed to list DNS records from provider", ex);
            throw new CloudRuntimeException("Failed to fetch DNS records");
        }
    }

    @Override
    public List<String> listProviderNames() {
        List<String> providerNames = new ArrayList<>();
        if (dnsProviders != null) {
            for (DnsProvider provider : dnsProviders) {
                providerNames.add(provider.getProviderType().toString());
            }
        }
        return providerNames;
    }

    @Override
    public DnsZone allocateDnsZone(CreateDnsZoneCmd cmd) {
        if (StringUtils.isBlank(cmd.getName())) {
            throw new InvalidParameterValueException("DNS zone name cannot be empty");
        }

        String dnsZoneName = DnsProviderUtil.normalizeDomainForDb(cmd.getName());
        DnsServerVO server = dnsServerDao.findById(cmd.getDnsServerId());
        if (server == null) {
            throw new InvalidParameterValueException(String.format("DNS server not found for the given ID: %s", cmd.getDnsServerId()));
        }
        Account caller = CallContext.current().getCallingAccount();
        boolean isOwner = (server.getAccountId() == caller.getId());
        if (!isOwner) {
            if (!server.getPublicServer()) {
                throw new PermissionDeniedException("You do not have permission to use this DNS server.");
            }
            dnsZoneName = DnsProviderUtil.appendPublicSuffixToZone(dnsZoneName, server.getPublicDomainSuffix());
            checkDnsZoneNameConflictsAcrossAccounts(dnsZoneName, server.getId(), caller.getId());
        }
        DnsZone.ZoneType type = cmd.getType();
        DnsZoneVO existing = dnsZoneDao.findByNameServerAndType(dnsZoneName, server.getId(), type);
        if (existing != null) {
            throw new InvalidParameterValueException("DNS zone already exists on this server.");
        }
        DnsZoneVO dnsZoneVO = new DnsZoneVO(dnsZoneName, type, server.getId(), caller.getId(), caller.getDomainId(), cmd.getDescription());
        return dnsZoneDao.persist(dnsZoneVO);
    }

    /**
     * Rejects a DNS zone name that is equal to, a DNS child of, or a DNS parent of an existing zone owned by a
     * different account on the same DNS server. Without this, a co-tenant could register e.g.
     * {@code www.victimzone.<suffix>} on a shared public server and shadow the victim's records in the
     * authoritative name server, since the more specific zone wins resolution.
     */
    private void checkDnsZoneNameConflictsAcrossAccounts(String dnsZoneName, long dnsServerId, long callerAccountId) {
        String requestedName = dnsZoneName.toLowerCase();
        List<DnsZoneVO> existingZones = dnsZoneDao.listByDnsServerId(dnsServerId);
        for (DnsZoneVO zone : existingZones) {
            if (zone.getAccountId() == callerAccountId) {
                continue;
            }
            String existingName = zone.getName().toLowerCase();
            if (requestedName.equals(existingName) || requestedName.endsWith("." + existingName)
                    || existingName.endsWith("." + requestedName)) {
                throw new PermissionDeniedException(String.format("DNS zone name %s conflicts with an existing DNS " +
                        "zone owned by another account on this DNS server.", dnsZoneName));
            }
        }
    }

    @Override
    public DnsZone provisionDnsZone(long dnsZoneId, boolean isExistingZone) {
        DnsZoneVO dnsZone = dnsZoneDao.findById(dnsZoneId);
        if (dnsZone == null) {
            throw new CloudRuntimeException(DNS_PROVISION_ALLOCATION_FAILED);
        }
        DnsServerVO server = dnsServerDao.findById(dnsZone.getDnsServerId());
        if (server == null) {
            dnsZoneDao.remove(dnsZoneId);
            throw new CloudRuntimeException(DNS_PROVISION_ALLOCATION_FAILED);
        }
        try {
            DnsProvider provider = getProviderByType(server.getProviderType());
            if (isExistingZone) {
                if (!provider.dnsZoneExists(server, dnsZone)) {
                    throw new CloudRuntimeException(DNS_PROVISION_CREATE_FAILED);
                }
            } else {
                String externalReferenceId = provider.provisionZone(server, dnsZone);
                dnsZone.setExternalReference(externalReferenceId);
            }
            dnsZone.setState(DnsZone.State.Active);
            dnsZoneDao.update(dnsZone.getId(), dnsZone);
            logger.debug("DNS zone provisioning completed");
        } catch (Exception ex) {
            dnsZoneDao.remove(dnsZoneId);
            final String stageCode = classifyProvisioningFailure(ex);
            logger.error("DNS zone provisioning failed at {}", stageCode);
            throw new CloudRuntimeException(stageCode);
        }
        return dnsZone;
    }


    public DnsServerResponse createDnsServerResponse(DnsServer dnsServer) {
        DnsServerJoinVO serverJoin = dnsServerJoinDao.findById(dnsServer.getId());
        if (serverJoin == null) {
            throw new CloudRuntimeException(String.format("DNS server not found for ID: %s", dnsServer.getId()));
        }
        return createDnsServerResponse(serverJoin);
    }

    DnsServerResponse createDnsServerResponse(DnsServerJoinVO server) {
        DnsServerResponse response = new DnsServerResponse();
        response.setId(server.getUuid());
        response.setName(server.getName());
        response.setUrl(server.getUrl());
        response.setPort(server.getPort());
        response.setProvider(server.getProviderType());
        response.setPublic(server.isPublicServer());
        response.setNameServers(server.getNameServers());
        response.setPublicDomainSuffix(server.getPublicDomainSuffix());
        response.setAccountName(server.getAccountName());
        response.setDomainId(server.getDomainUuid()); // Note: APIs always return UUIDs, not internal DB IDs!
        response.setDomainName(server.getDomainName());
        response.setState(server.getState().name());
        response.setObjectName("dnsserver");
        return response;
    }

    @Override
    public DnsZoneResponse createDnsZoneResponse(DnsZone dnsZone) {
        DnsZoneJoinVO zoneJoinVO = dnsZoneJoinDao.findById(dnsZone.getId());
        if (zoneJoinVO == null) {
            throw new CloudRuntimeException(String.format("DNS zone join view not found for ID: %s", dnsZone.getId()));
        }
        return createDnsZoneResponse(zoneJoinVO);
    }

    DnsZoneResponse createDnsZoneResponse(DnsZoneJoinVO zone) {
        DnsZoneResponse response = new DnsZoneResponse();
        response.setId(zone.getUuid());
        response.setName(zone.getName());
        response.setDnsServerId(zone.getDnsServerUuid());
        response.setAccountName(zone.getAccountName());
        response.setDomainId(zone.getDomainUuid());
        response.setDomainName(zone.getDomainName());
        response.setDnsServerName(zone.getDnsServerName());
        response.setDnsServerAccountName(zone.getDnsServerAccountName());
        response.setState(zone.getState());
        response.setDescription(zone.getDescription());
        return response;
    }

    @Override
    public DnsRecordResponse createDnsRecordResponse(DnsRecord record) {
        DnsRecordResponse res = new DnsRecordResponse();
        res.setName(record.getName());
        res.setType(record.getType());
        res.setContent(record.getContents());
        res.setTtl(record.getTtl());
        return res;
    }

    @Override
    public DnsZoneNetworkMapResponse associateZoneToNetwork(AssociateDnsZoneToNetworkCmd cmd) {
        Account caller = CallContext.current().getCallingAccount();
        DnsZoneVO dnsZone = dnsZoneDao.findById(cmd.getDnsZoneId());
        if (dnsZone == null) {
            throw new InvalidParameterValueException("DNS zone not found.");
        }
        accountMgr.checkAccess(caller, null, true, dnsZone);
        DnsServerVO dnsServer = dnsServerDao.findById(dnsZone.getDnsServerId());
        if (dnsServer == null) {
            throw new CloudRuntimeException("The underlying DNS server for this DNS zone is missing.");
        }
        NetworkVO network = networkDao.findById(cmd.getNetworkId());
        if (network == null) {
            throw new InvalidParameterValueException("Network not found.");
        }
        if (NetworkVO.GuestType.Isolated.equals(network.getGuestType())) {
            if (!DnsProviderType.Technitium.equals(dnsServer.getProviderType())) {
                throw new CloudRuntimeException("Automatic DNS registration for Isolated networks is supported only by the Technitium provider.");
            }
            final String prefix = "zone." + dnsZone.getUuid() + ".";
            final String mode = dnsServer.getDetail(prefix + "mode");
            final String allowedNetworks = dnsServer.getDetail(prefix + "networks");
            final String allowedCidrs = dnsServer.getDetail(prefix + "allow");
            final String rib = dnsServer.getDetail(prefix + "rib");
            final String ribUrl = dnsServer.getDetail("bgp_rib_url");
            final String ribAllowedHosts = dnsServer.getDetail("bgp_rib_allowed_hosts");
            if (!"restricted".equalsIgnoreCase(mode)) {
                throw new CloudRuntimeException("Isolated-network DNS requires administrator detail " + prefix + "mode=restricted.");
            }
            if (!csvContains(allowedNetworks, network.getUuid())) {
                throw new CloudRuntimeException("Network " + network.getUuid() + " is not present in administrator detail "
                        + prefix + "networks.");
            }
            if (StringUtils.isBlank(network.getCidr()) || !csvContains(allowedCidrs, network.getCidr())) {
                throw new CloudRuntimeException("The network CIDR must be present exactly in administrator detail "
                        + prefix + "allow.");
            }
            // BGP PRECONDITION. A dynamically routed network with no peer attached is a
            // configuration error, not a reachability problem: say so before spending a probe,
            // and refuse rather than publishing names into a prefix nothing is configured to
            // advertise. Statically routed networks are unaffected, and the service falls back
            // to account-level (system) peers, so a system-peer deployment is not refused.
            if (routedIpv4Manager.isDynamicRoutedNetwork(network)) {
                final List<? extends BgpPeer> peers;
                if (network.getVpcId() != null) {
                    final Vpc vpc = vpcDao.findById(network.getVpcId());
                    if (vpc == null) {
                        throw new CloudRuntimeException("The VPC for network " + network.getUuid()
                                + " is missing; cannot verify BGP routing.");
                    }
                    peers = bgpService.getBgpPeersForVpc(vpc);
                } else {
                    peers = bgpService.getBgpPeersForNetwork(network);
                }
                if (peers == null || peers.isEmpty()) {
                    throw new CloudRuntimeException("Network " + network.getUuid()
                            + " is dynamically routed but has no BGP peer attached; attach one"
                            + " (changeBgpPeersForVpc/changeBgpPeersForNetwork, or an account-level peer)"
                            + " before associating DNS.");
                }
                logger.debug("BGP precondition passed for network {} ({} peer(s) attached).",
                        network.getUuid(), peers.size());
            }
            // ROUTING PROOF. Two mutually exclusive modes, both fail-closed:
            //   rib=required  -> strict BGP proof from the configured RIB oracle (opt-in per zone)
            //   otherwise     -> a functional reachability probe from THIS management server
            // The default was previously a hard requirement for the oracle, which made every
            // Isolated association impossible until an operator built one. A prefix that is not
            // routed to this vantage point is the failure the gate exists to catch, and a gateway
            // that answers ICMP proves exactly that; it does not claim to prove what the router
            // advertises, and it is labelled accordingly.
            if ("required".equalsIgnoreCase(rib)) {
                if (StringUtils.isBlank(ribUrl) || StringUtils.isBlank(ribAllowedHosts)) {
                    throw new CloudRuntimeException("Isolated-network DNS requires bgp_rib_url and "
                            + "bgp_rib_allowed_hosts when " + prefix + "rib=required.");
                }
            } else if (!StringUtils.isBlank(rib)) {
                throw new CloudRuntimeException("Administrator detail " + prefix + "rib=" + rib
                        + " is not understood; the only accepted value is 'required'.");
            } else {
                requireRoutedGateway(network, prefix);
            }
            final String subDomain = cmd.getSubDomain();
            if (StringUtils.isBlank(subDomain) || !subDomain.trim().matches("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")) {
                throw new CloudRuntimeException("Isolated-network DNS requires a unique RFC-compatible subdomain.");
            }
        } else if (!NetworkVO.GuestType.Shared.equals(network.getGuestType())) {
            throw new CloudRuntimeException(String.format("Operation is not permitted for network type: %s", network.getGuestType()));
        }
        accountMgr.checkAccess(caller, null, true, network);
        DnsZoneNetworkMapVO existing = dnsZoneNetworkMapDao.findByNetworkId(network.getId());
        if (existing != null) {
            throw new InvalidParameterValueException("Network has existing DNS zone associated to it.");
        }

        DnsZoneNetworkMapVO mapping = new DnsZoneNetworkMapVO(dnsZone.getId(), network.getId(), cmd.getSubDomain());
        dnsZoneNetworkMapDao.persist(mapping);
        DnsZoneNetworkMapResponse response = new DnsZoneNetworkMapResponse();
        response.setId(mapping.getUuid());
        response.setDnsZoneId(dnsZone.getUuid());
        response.setNetworkId(network.getUuid());
        response.setSubDomain(mapping.getSubDomain());
        return response;
    }

    @Override
    public boolean disassociateZoneFromNetwork(DisassociateDnsZoneFromNetworkCmd cmd) {
        DnsZoneNetworkMapVO mapping = dnsZoneNetworkMapDao.findByNetworkId(cmd.getNetworkId());
        if (mapping == null) {
            throw new InvalidParameterValueException("No DNS zone is associated to specified network.");
        }
        DnsZoneVO zone = dnsZoneDao.findById(mapping.getDnsZoneId());
        if (zone == null) {
            // If the zone is missing but the mapping exists (shouldn't happen due to CASCADE DELETE),
            // clean up the orphaned mapping.
            return dnsZoneNetworkMapDao.remove(mapping.getId());
        }
        Account caller = CallContext.current().getCallingAccount();
        accountMgr.checkAccess(caller, null, true, zone);
        return dnsZoneNetworkMapDao.remove(mapping.getId());
    }

    @Override
    public void checkDnsServerPermission(Account caller, DnsServer dnsServer) throws PermissionDeniedException {
        if (caller.getId() == dnsServer.getAccountId()) {
            return;
        }
        if (!dnsServer.getPublicServer()) {
            throw new PermissionDeniedException(caller + "is not allowed to access the DNS server " + dnsServer.getName());
        }
        Account owner = getAccount(dnsServer.getAccountId());
        if (!domainDao.isChildDomain(owner.getDomainId(), caller.getDomainId())) {
            throw new PermissionDeniedException(caller + "is not allowed to access the DNS server " + dnsServer.getName());
        }
    }

    @Override
    public void checkDnsZonePermission(Account caller, DnsZone zone) {
        if (caller.getId() != zone.getAccountId()) {
            throw new PermissionDeniedException(caller + "is not allowed to access the DNS Zone " + zone.getName());
        }
    }

    public Account getAccount(long accountId) {
        return accountDao.findByIdIncludingRemoved(accountId);
    }

    @Override
    public boolean start() {
        if (dnsProviders == null || dnsProviders.isEmpty()) {
            logger.warn("DNS Framework started but no provider plugins were found!");
        } else {
            logger.info("DNS Framework started with: {} providers.",  dnsProviders.size());
        }
        return true;
    }

    @Override
    public boolean configure(String name, Map<String, Object> params) throws ConfigurationException {
        messageBus.subscribe(VirtualMachineManager.Topics.VM_LIFECYCLE_STATE, new VmLifecycleSubscriber());
        messageBus.subscribe(Nic.Topics.NIC_LIFECYCLE, new NicLifecycleSubscriber());
        messageBus.subscribe(VirtualMachineManager.Topics.VM_ACTION, new VmRenameActionSubscriber());
        // Lambdas, not named inner classes: the package patch set is a fixed 16-entry manifest, and
        // a new top-level or inner class compiles to a new .class file the installer would prune —
        // the outer class then throws NoClassDefFoundError at startup. A lambda compiles into the
        // outer class and needs no manifest entry.
        messageBus.subscribe(NetworkService.MESSAGE_ASSIGN_NIC_SECONDARY_IP_EVENT,
                (senderAddress, subject, args) -> handleSecondaryIpEvent(args));
        messageBus.subscribe(NetworkService.MESSAGE_RELEASE_NIC_SECONDARY_IP_EVENT,
                (senderAddress, subject, args) -> handleSecondaryIpEvent(args));
        // Power state is the out-of-band channel: the host agent reports what is actually powered
        // on, so this is what catches a hypervisor-level stop/start, a host reboot or HA restart —
        // none of which publish VM_LIFECYCLE_STATE. Payload is the instance id alone; the state is
        // read through the entity service, never a DAO, and the record is never deleted on power-off
        // (a stopped VM keeps its reserved address).
        messageBus.subscribe(VirtualMachineManager.Topics.VM_POWER_STATE,
                (senderAddress, subject, args) -> handlePowerStateReport(args));
        return true;
    }

    @Override
    public List<Class<?>> getCommands() {
        List<Class<?>> cmdList = new ArrayList<>();

        cmdList.add(ListDnsProvidersCmd.class);
        // DNS Server Commands
        cmdList.add(AddDnsServerCmd.class);
        cmdList.add(ListDnsServersCmd.class);
        cmdList.add(DeleteDnsServerCmd.class);
        cmdList.add(UpdateDnsServerCmd.class);

        // DNS Zone Commands
        cmdList.add(CreateDnsZoneCmd.class);
        cmdList.add(ListDnsZonesCmd.class);
        cmdList.add(DeleteDnsZoneCmd.class);
        cmdList.add(UpdateDnsZoneCmd.class);
        cmdList.add(AssociateDnsZoneToNetworkCmd.class);
        cmdList.add(DisassociateDnsZoneFromNetworkCmd.class);

        // DNS Record Commands
        cmdList.add(CreateDnsRecordCmd.class);
        cmdList.add(ListDnsRecordsCmd.class);
        cmdList.add(DeleteDnsRecordCmd.class);
        return cmdList;
    }

    public List<DnsProvider> getDnsProviders() {
        return dnsProviders;
    }

    public void setDnsProviders(List<DnsProvider> dnsProviders) {
        this.dnsProviders = dnsProviders;
    }

    class VmLifecycleSubscriber implements MessageSubscriber {

        @Override
        public void onPublishMessage(String senderAddress, String subject, Object args) {
            try {
                logger.trace("VM lifecycle event: {},  {}, {}", senderAddress, subject, args);

                @SuppressWarnings("unchecked")
                Map<String, Object> event = (Map<String, Object>) args;
                VirtualMachine.State oldState = (VirtualMachine.State) event.get(ApiConstants.OLD_STATE);
                VirtualMachine.State newState = (VirtualMachine.State) event.get(ApiConstants.NEW_STATE);
                if (oldState == newState) {
                    logger.debug("Instance state is unchanged, skip event processing");
                    return;
                }
                long instanceId = (long) event.get(ApiConstants.INSTANCE_ID);
                switch (newState) {
                    case Running:
                        handleVmCreateEvent(instanceId);
                        break;
                    case Destroyed:
                        handleVmDestroyEvent(instanceId);
                        break;
                    default:
                        logger.warn("Ignoring lifecycle event for Instance ID: {}, unsupported state={}", instanceId, newState);
                }
            } catch (Exception ex) {
                logger.error("Failed to process Instance lifecycle event", ex);
            }
        }
    }

    class NicLifecycleSubscriber implements MessageSubscriber {
        @Override
        public void onPublishMessage(String senderAddress, String subject, Object args) {
            try {
                logger.trace("NIC lifecycle event: {},  {}, {}", senderAddress, subject, args);

                @SuppressWarnings("unchecked")
                Map<String, Object> event = (Map<String, Object>) args;
                String eventType = (String) event.get(ApiConstants.EVENT_TYPE);
                Long nicId = (Long) event.get(ApiConstants.NIC_ID);
                Long instanceId = (Long) event.get(ApiConstants.INSTANCE_ID);
                if (nicId == null || instanceId == null) {
                    logger.warn("Insufficient data to process NIC lifecycle event: {}", args);
                    return;
                }

                switch (eventType) {
                    case EVENT_NIC_CREATE:
                        handleNicPlug(instanceId, nicId);
                        break;
                    case EVENT_NIC_DELETE:
                        handleNicUnplug(instanceId, nicId);
                        break;
                    case EVENT_NIC_UPDATE:
                        handleNicRefresh(instanceId, nicId);
                        break;
                    default:
                        logger.warn("Ignoring lifecycle event for NIC with ID: {}, unsupported eventType={}", nicId, eventType);
                }
            } catch (Exception ex) {
                logger.error("Failed to process NIC lifecycle event", ex);
            }

        }
    }

    /**
     * Secondary IP assign/release. The payload is the secondary-IP id on assign and the
     * {@link NicSecondaryIpVO} itself on release; neither arrives as a NIC lifecycle event, which
     * is why a NIC-only subscription never sees these changes. Expressed as a method plus a lambda
     * so no extra class file is added to the 16-entry package manifest.
     */
    private void handleSecondaryIpEvent(Object args) {
        try {
            NicSecondaryIpVO secondary = null;
            if (args instanceof Long) {
                secondary = nicSecondaryIpDao.findById((Long) args);
            } else if (args instanceof NicSecondaryIpVO) {
                secondary = (NicSecondaryIpVO) args;
            }
            if (secondary == null) {
                logger.debug("Secondary IP event without a resolvable record; ignored");
                return;
            }
            handleNicRefresh(secondary.getVmId(), secondary.getNicId());
        } catch (Exception ex) {
            logger.error("Failed to process secondary IP event", ex);
        }
    }

    /**
     * Out-of-band power-state report. The payload is only the instance id, so the state is read
     * through the entity service rather than a DAO. Power-on re-syncs the record (idempotent);
     * power-off is deliberately a no-op, because a stopped VM keeps its reserved address and
     * unpublishing on a hypervisor-level power-off would make DNS lie.
     */
    private void handlePowerStateReport(final Object args) {
        if (!(args instanceof Long)) {
            return;
        }
        final long instanceId = (Long) args;
        try {
            final VMInstanceVO instance = entityManager.findById(VMInstanceVO.class, instanceId);
            if (instance == null || instance.getPowerState() == null) {
                return;
            }
            switch (instance.getPowerState()) {
                case PowerOn:
                    logger.debug("Power-on report for instance {}: resyncing DNS records.", instanceId);
                    handleVmCreateEvent(instanceId);
                    break;
                case PowerOff:
                case PowerReportMissing:
                    logger.debug("Power state {} for instance {}: DNS record retained (a stopped VM keeps its address).",
                            instance.getPowerState(), instanceId);
                    break;
                default:
                    break;
            }
        } catch (Exception ex) {
            logger.error("Failed to process power state report", ex);
        }
    }

    class VmRenameActionSubscriber implements MessageSubscriber {

        @Override
        public void onPublishMessage(String senderAddress, String subject, Object args) {
            try {
                logger.trace("VM action event: {},  {}, {}", senderAddress, subject, args);

                @SuppressWarnings("unchecked")
                Map<String, Object> event = (Map<String, Object>) args;
                String eventType = (String) event.get(ApiConstants.EVENT_TYPE);
                if (!eventType.equalsIgnoreCase(EVENT_VM_UPDATE)) {
                    return;
                }
                String newHostName = (String) event.get(ApiConstants.HOST_NAME);
                String oldHostName = (String) event.get(ApiConstants.OLD_HOST_NAME);
                if (oldHostName.equalsIgnoreCase(newHostName)) {
                    logger.debug("Instance hostname is unchanged, skip event processing");
                    return;
                }
                long instanceId = (long) event.get(ApiConstants.INSTANCE_ID);
                handleVmHostnameChanged(instanceId, newHostName);
            } catch (Exception ex) {
                logger.error("Failed to process Instance action event", ex);
            }
        }
    }

    void handleVmCreateEvent(long instanceId) {
        VirtualMachine instance = vmInstanceDao.findById(instanceId);
        if (instance == null) {
            logger.debug("Instance is not found for the given ID: {}", instanceId);
            return;
        }
        List<NicDnsJoinVO> mappedNics = nicDnsJoinDao.listActiveByVmId(instanceId);
        if (CollectionUtils.isEmpty(mappedNics)) {
            logger.debug("No active DNS zone associated to NICs");
            return;
        }
        Map<Long, Map<String, List<NicDnsJoinVO>>> dnsZoneRecordNicMap = new HashMap<>();
        for (NicDnsJoinVO nic : mappedNics) {
            DnsZoneVO targetZone = dnsZoneDao.findById(nic.getDnsZoneId());
            if (targetZone == null) {
                continue;
            }
            String targetDnsRecordUrl = prepareDnsRecordUrl(instance.getHostName(), nic.getSubDomain(), targetZone.getName());
            dnsZoneRecordNicMap.computeIfAbsent(targetZone.getId(), k -> new HashMap<>())
                    .computeIfAbsent(targetDnsRecordUrl, k -> new ArrayList<>())
                    .add(nic);
        }

        for (Map.Entry<Long, Map<String, List<NicDnsJoinVO>>> zoneEntry : dnsZoneRecordNicMap.entrySet()) {
            long targetZoneId = zoneEntry.getKey();
            for (Map.Entry<String, List<NicDnsJoinVO>> dnsUrlEntry : zoneEntry.getValue().entrySet()) {
                String dnsRecordUrl = dnsUrlEntry.getKey();
                List<NicDnsJoinVO> nicsForThisFqdn = dnsUrlEntry.getValue();
                try {
                    if (isDnsCollision(dnsRecordUrl, targetZoneId, instanceId)) {
                        continue;
                    }
                    Transaction.execute(new TransactionCallbackWithExceptionNoReturn<DnsProviderException>() {
                        @Override
                        public void doInTransactionWithoutResult(TransactionStatus status) throws DnsProviderException {
                            for (NicDnsJoinVO nic : nicsForThisFqdn) {
                                nicDetailsDao.addDetail(nic.getId(), ApiConstants.NIC_DNS_NAME, dnsRecordUrl, true);
                            }
                        }
                    });
                    // Network I/O runs only after the intent transaction committed. A failure
                    // leaves durable intent for reconciliation rather than holding DB locks.
                    syncDnsRecordsState(instanceId, dnsRecordUrl, targetZoneId);
                } catch (DnsProviderException ex) {
                    logger.error("Failed to register DNS record: {} in provider for Instance: {}", dnsRecordUrl, instance.getUuid(), ex);
                } catch (Exception ex) {
                    logger.warn("Failed to register DNS record: {} for Instance: {}", dnsRecordUrl, instance.getUuid(), ex);
                }
            }
        }
    }

    void handleVmDestroyEvent(long instanceId) {
        List<NicDnsJoinVO> historicalNics = nicDnsJoinDao.listIncludingRemovedByVmId(instanceId);
        if (CollectionUtils.isEmpty(historicalNics)) {
            return;
        }
        Map<Long, Map<String, List<NicDnsJoinVO>>> groupByDnsZone = new HashMap<>();
        for (NicDnsJoinVO nic : historicalNics) {
            // If the DNS record url is null, it means this NIC was never registered in nic_details
            if (nic.getNicDnsName() == null) {
                continue;
            }
            groupByDnsZone
                    .computeIfAbsent(nic.getDnsZoneId(), k -> new HashMap<>())
                    .computeIfAbsent(nic.getNicDnsName(), k -> new ArrayList<>())
                    .add(nic);
        }

        for (Map.Entry<Long, Map<String, List<NicDnsJoinVO>>> zoneEntry : groupByDnsZone.entrySet()) {
            long targetZoneId = zoneEntry.getKey();
            for (Map.Entry<String, List<NicDnsJoinVO>> dnsRecordEntry : zoneEntry.getValue().entrySet()) {
                String dnsRecordUrl = dnsRecordEntry.getKey();
                List<NicDnsJoinVO> nicsForDnsUrl = dnsRecordEntry.getValue();

                try {
                    Transaction.execute(new TransactionCallbackWithExceptionNoReturn<DnsProviderException>() {
                        @Override
                        public void doInTransactionWithoutResult(TransactionStatus status) throws DnsProviderException {
                            for (NicDnsJoinVO nic : nicsForDnsUrl) {
                                nicDetailsDao.removeDetail(nic.getId(), ApiConstants.NIC_DNS_NAME);
                            }
                        }
                    });
                    // Post-commit: the provider must never extend the DB transaction with HTTP.
                    syncDnsRecordsState(instanceId, dnsRecordUrl, targetZoneId, nicsForDnsUrl);
                    logger.debug("Successfully cleaned up DNS record: {} for Instance with ID: {}", dnsRecordUrl, instanceId);
                } catch (DnsProviderException ex) {
                    logger.error("Failed to cleanup DNS record: {} in provider", dnsRecordUrl, ex);
                } catch (Exception ex) {
                    logger.error("Failed DNS record: {} cleanup for Instance", dnsRecordUrl, ex);
                }
            }
        }
    }

    void handleVmHostnameChanged(long instanceId, String newHostName) {
        VirtualMachine instance = vmInstanceDao.findById(instanceId);
        if (instance == null) {
            logger.debug("Instance is not found for the given ID: {}", instanceId);
            return;
        }

        List<NicDnsJoinVO> mappedNics = nicDnsJoinDao.listActiveByVmId(instanceId);
        if (CollectionUtils.isEmpty(mappedNics)) {
            return;
        }

        Map<Long, Map<String, List<NicDnsJoinVO>>> dnsZoneNewRecordNicMap = new HashMap<>();
        for (NicDnsJoinVO nic : mappedNics) {
            DnsZoneVO targetZone = dnsZoneDao.findById(nic.getDnsZoneId());
            if (targetZone == null) {
                continue;
            }

            String oldDnsRecordUrl = nic.getNicDnsName();
            String newDnsRecordUrl = prepareDnsRecordUrl(newHostName, nic.getSubDomain(), targetZone.getName());
            if (newDnsRecordUrl.equals(oldDnsRecordUrl)) {
                continue;
            }

            dnsZoneNewRecordNicMap.computeIfAbsent(targetZone.getId(), k -> new HashMap<>())
                    .computeIfAbsent(newDnsRecordUrl, k -> new ArrayList<>())
                    .add(nic);
        }

        for (Map.Entry<Long, Map<String, List<NicDnsJoinVO>>> zoneEntry : dnsZoneNewRecordNicMap.entrySet()) {
            long targetZoneId = zoneEntry.getKey();

            for (Map.Entry<String, List<NicDnsJoinVO>> newUrlEntry : zoneEntry.getValue().entrySet()) {
                String newDnsRecordUrl = newUrlEntry.getKey();
                List<NicDnsJoinVO> nicsForThisFqdn = newUrlEntry.getValue();

                try {
                    Set<String> oldDnsRecordUrls = new HashSet<>();
                    Transaction.execute(new TransactionCallbackWithExceptionNoReturn<DnsProviderException>() {
                        @Override
                        public void doInTransactionWithoutResult(TransactionStatus status) throws DnsProviderException {
                            for (NicDnsJoinVO nic : nicsForThisFqdn) {
                                if (nic.getNicDnsName() != null) {
                                    oldDnsRecordUrls.add(nic.getNicDnsName());
                                    nicDetailsDao.removeDetail(nic.getId(), ApiConstants.NIC_DNS_NAME);
                                }
                            }
                        }
                    });
                    for (String oldUrl : oldDnsRecordUrls) {
                        syncDnsRecordsState(instanceId, oldUrl, targetZoneId, nicsForThisFqdn);
                    }

                    if (isDnsCollision(newDnsRecordUrl, targetZoneId, instanceId)) {
                        continue;
                    }
                    Transaction.execute(new TransactionCallbackWithExceptionNoReturn<DnsProviderException>() {
                        @Override
                        public void doInTransactionWithoutResult(TransactionStatus status) throws DnsProviderException {
                            for (NicDnsJoinVO nic : nicsForThisFqdn) {
                                nicDetailsDao.addDetail(nic.getId(), ApiConstants.NIC_DNS_NAME, newDnsRecordUrl, true);
                            }
                        }
                    });
                    syncDnsRecordsState(instanceId, newDnsRecordUrl, targetZoneId);
                    logger.debug("Successfully handled DNS Rename to: {}", newDnsRecordUrl);

                } catch (Exception ex) {
                    logger.error("Failed to process VM Rename for Instance: {}", instance.getUuid(), ex);
                    throw new CloudRuntimeException(String.format("DNS API Sync Failed for Rename to %s", newDnsRecordUrl), ex);
                }
            }
        }
    }

    void handleNicPlug(long instanceId, long nicId) {
        VirtualMachine instance = vmInstanceDao.findById(instanceId);
        if (instance == null || !VM_ALLOWED_STATES.contains(instance.getState())) {
            return;
        }
        NicDnsJoinVO nic = nicDnsJoinDao.findById(nicId);
        if (nic == null) {
            logger.debug("NIC with ID: {} doesn't have DNS zone associated", nicId);
            return;
        }

        DnsZoneVO targetZone = dnsZoneDao.findById(nic.getDnsZoneId());
        if (targetZone == null) {
            return;
        }

        String dnsRecordUrl = prepareDnsRecordUrl(instance.getHostName(), nic.getSubDomain(), targetZone.getName());
        try {
            if (isDnsCollision(dnsRecordUrl, targetZone.getId(), instanceId)) {
                return;
            }
            Transaction.execute(new TransactionCallbackWithExceptionNoReturn<DnsProviderException>() {
                @Override
                public void doInTransactionWithoutResult(TransactionStatus status) throws DnsProviderException {
                    nicDetailsDao.addDetail(nicId, ApiConstants.NIC_DNS_NAME, dnsRecordUrl, true);
                }
            });
            syncDnsRecordsState(instanceId, dnsRecordUrl, targetZone.getId());
            logger.debug("Successfully synced DNS on NIC Plug for: {}", dnsRecordUrl);
        } catch (DnsProviderException ex) {
            logger.error("Failed to register DNS record: {} in provider for Instance: {}", dnsRecordUrl, instance.getUuid(), ex);
        } catch (Exception ex) {
            logger.warn("Failed to register DNS record: {} for Instance: {}", dnsRecordUrl, instance.getUuid(), ex);
        }
    }

    void handleNicUnplug(long instanceId, long nicId) {
        NicDnsJoinVO nic = nicDnsJoinDao.findByIdIncludingRemoved(nicId);
        if (nic == null || nic.getNicDnsName() == null) {
            return;
        }
        String dnsRecordUrl = nic.getNicDnsName();
        long dnsZoneId = nic.getDnsZoneId();

        try {
            Transaction.execute(new TransactionCallbackWithExceptionNoReturn<DnsProviderException>() {
                @Override
                public void doInTransactionWithoutResult(TransactionStatus status) throws DnsProviderException {
                    nicDetailsDao.removeDetail(nicId, ApiConstants.NIC_DNS_NAME);
                }
            });
            syncDnsRecordsState(instanceId, dnsRecordUrl, dnsZoneId, java.util.List.of(nic));
            logger.debug("Successfully synced DNS record: {} on NIC unplug", dnsRecordUrl);
        } catch (DnsProviderException ex) {
            logger.error("Failed to sync DNS record: {} on NIC unplug in provider", dnsRecordUrl);
        } catch (Exception ex) {
            logger.error("Failed to sync DNS record: {} on NIC unplug ", dnsRecordUrl);
        }
    }

    private void handleNicRefresh(long instanceId, long nicId) {
        handleNicUnplug(instanceId, nicId);
        handleNicPlug(instanceId, nicId);
    }

    String prepareDnsRecordUrl(String hostName, String subDomain, String dnsZoneName) {
        List<String> parts = new ArrayList<>();
        parts.add(hostName);
        if (StringUtils.isNotBlank(subDomain)) {
            parts.add(subDomain.trim());
        }
        parts.add(dnsZoneName);
        return String.join(".", parts);
    }

    private boolean isDnsCollision(String dnsRecordUrl, long targetZoneId, long instanceId) {
        NicDnsJoinVO existing = nicDnsJoinDao.findActiveByDnsRecordAndZone(targetZoneId, dnsRecordUrl);
        if (existing != null && existing.getInstanceId() != instanceId) {
            logger.error("DNS collision: cannot register DNS record: {}. Already owned by Instance: {}.",
                    dnsRecordUrl, existing.getInstanceId());

            String description = String.format("Instance hostname change resulted in a DNS collision. " +
                    "The requested DNS record '%s' is already in use.", dnsRecordUrl);
            ActionEventUtils.onActionEvent(User.UID_SYSTEM, Account.ACCOUNT_ID_SYSTEM, Domain.ROOT_DOMAIN,
                    EventTypes.EVENT_DNS_NAME_COLLISION, description, instanceId, ApiCommandResourceType.VirtualMachine.toString());
            return true;
        }
        return false;
    }

    public void syncDnsRecordsState(Long instanceId, String dnsRecordUrl, long dnsZoneId) throws DnsProviderException {
        syncDnsRecordsState(instanceId, dnsRecordUrl, dnsZoneId, java.util.Collections.emptyList());
    }

    /**
     * Synchronize current values and, when deleting, remove only addresses proven by the lifecycle
     * event's historical NICs. A null-content name/type delete is never emitted by automation.
     */
    private void syncDnsRecordsState(Long instanceId, String dnsRecordUrl, long dnsZoneId,
                                     List<NicDnsJoinVO> historicalNics) throws DnsProviderException {
        DnsZone dnsZone = dnsZoneDao.findById(dnsZoneId);
        if (dnsZone == null) {
            logger.error("DNS zone not found for the provided ID: {}", dnsZoneId);
            return;
        }
        DnsServerVO dnsServer = dnsServerDao.findById(dnsZone.getDnsServerId());
        List<NicDnsJoinVO> activeNics = nicDnsJoinDao.listActiveByVmIdZoneAndDnsRecord(instanceId, dnsZoneId, dnsRecordUrl);

        final boolean includeSecondary = dnsServer != null
                && "include".equalsIgnoreCase(dnsServer.getDetail(DETAIL_SECONDARY_IPS));
        List<String> ipv4s = new ArrayList<>();
        List<String> ipv6s = new ArrayList<>();
        for (NicDnsJoinVO nic : activeNics) {
            addUniqueAddress(ipv4s, nic.getIp4Address());
            addUniqueAddress(ipv6s, nic.getIp6Address());
            if (includeSecondary) {
                addSecondaryAddresses(nic.getId(), ipv4s, ipv6s);
            }
        }

        final List<String> oldIpv4s = new ArrayList<>();
        final List<String> oldIpv6s = new ArrayList<>();
        if (historicalNics != null) {
            for (NicDnsJoinVO nic : historicalNics) {
                if (nic.getDnsZoneId() != dnsZoneId || !dnsRecordUrl.equals(nic.getNicDnsName())) {
                    continue;
                }
                addUniqueAddress(oldIpv4s, nic.getIp4Address());
                addUniqueAddress(oldIpv6s, nic.getIp6Address());
                if (includeSecondary) {
                    addSecondaryAddresses(nic.getId(), oldIpv4s, oldIpv6s);
                }
            }
        }

        logger.debug("Syncing DNS for: {}. Found: {} IPv4s and {} IPv6s.", dnsRecordUrl, ipv4s.size(), ipv6s.size());
        if (includeSecondary) {
            // This mode can publish addresses the lifecycle tables no longer describe: a released
            // or destroyed secondary IP is removed from nic_secondary_ip before the event is
            // handled, so the exact-value delete below cannot enumerate it. Converge against what
            // the zone actually serves instead of trusting the DB to still list every value.
            reconcileAddressValues(dnsServer, dnsZone, dnsRecordUrl, DnsRecord.RecordType.A, ipv4s);
            reconcileAddressValues(dnsServer, dnsZone, dnsRecordUrl, DnsRecord.RecordType.AAAA, ipv6s);
        }
        DnsProvider provider = getProviderByType(dnsServer.getProviderType());
        DnsRecord recordIpv4 = new DnsRecord(dnsRecordUrl, DnsRecord.RecordType.A, null, 3600);
        if (ipv4s.isEmpty()) {
            if (!oldIpv4s.isEmpty()) {
                recordIpv4.setContents(oldIpv4s);
                provider.deleteRecord(dnsServer, dnsZone, recordIpv4);
            }
        } else {
            recordIpv4.setContents(ipv4s);
            provider.addRecord(dnsServer, dnsZone, recordIpv4);
        }

        DnsRecord recordIpv6 = new DnsRecord(dnsRecordUrl, DnsRecord.RecordType.AAAA, null, 3600);
        if (ipv6s.isEmpty()) {
            if (!oldIpv6s.isEmpty()) {
                recordIpv6.setContents(oldIpv6s);
                provider.deleteRecord(dnsServer, dnsZone, recordIpv6);
            }
        } else {
            recordIpv6.setContents(ipv6s);
            provider.addRecord(dnsServer, dnsZone, recordIpv6);
        }
    }

    private static boolean csvContains(final String csv, final String expected) {
        if (StringUtils.isBlank(csv) || StringUtils.isBlank(expected)) {
            return false;
        }
        for (String value : csv.split(",")) {
            if (expected.trim().equalsIgnoreCase(value.trim())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Remove published addresses at {@code name} that are not in {@code desired}.
     *
     * <p>Only used by the opt-in secondary-IP mode. That mode can publish an address the lifecycle
     * tables no longer describe — a released or destroyed secondary IP is deleted from
     * {@code nic_secondary_ip} before the message-bus event is handled — so an exact-value delete
     * built from the database would leave it behind. Reading the zone and deleting the difference
     * makes the record converge regardless of what the DB still knows.
     */
    private void reconcileAddressValues(final DnsServerVO dnsServer, final DnsZone dnsZone,
                                        final String name, final DnsRecord.RecordType type,
                                        final List<String> desired) {
        final DnsProvider provider = getProviderByType(dnsServer.getProviderType());
        try {
            for (DnsRecord record : provider.listRecords(dnsServer, dnsZone)) {
                if (!name.equalsIgnoreCase(record.getName()) || record.getType() != type
                        || record.getContents() == null) {
                    continue;
                }
                for (String value : record.getContents()) {
                    if (!desired.contains(value)) {
                        provider.deleteRecord(dnsServer, dnsZone,
                                new DnsRecord(name, type, List.of(value), record.getTtl()));
                    }
                }
            }
        } catch (Exception e) {
            logger.warn("Could not reconcile published {} values for {}", type, name);
        }
    }

    /** Append an address once; the primary and a secondary can legitimately be the same string. */
    private static void addUniqueAddress(final List<String> target, final String value) {
        if (value != null && !value.isEmpty() && !target.contains(value)) {
            target.add(value);
        }
    }

    /**
     * Secondary addresses of one NIC, only consulted when the server opts in with
     * {@code technitium.secondary.ips=include}.
     */
    private void addSecondaryAddresses(final long nicId, final List<String> ipv4s, final List<String> ipv6s) {
        for (NicSecondaryIpVO secondary : nicSecondaryIpDao.listByNicId(nicId)) {
            addUniqueAddress(ipv4s, secondary.getIp4Address());
            addUniqueAddress(ipv6s, secondary.getIp6Address());
        }
    }

    /**
     * Prove the tier prefix is routed to THIS management server before a zone is associated.
     *
     * <p>This is the functional default in place of the BGP RIB proof. It does not claim to know
     * what the router advertises; it proves the tier's gateway answers from the vantage point that
     * will later publish records. A prefix that is not routed here yields names that resolve and go
     * nowhere, which is the failure this gate exists to catch. Strict BGP proof remains available
     * per zone with {@code zone.<uuid>.rib=required}.
     *
     * <p>ICMP goes through the platform {@code ping}: the JVM cannot open a raw socket as the
     * unprivileged management user, and {@code InetAddress.isReachable} falls back to TCP echo
     * (port 7), which is closed on every guest and reports a false negative. Measured on this
     * estate: a reachable guest and a reachable tier gateway both answered {@code ping} and both
     * returned {@code isReachable=false}.
     */
    private void requireRoutedGateway(final NetworkVO network, final String prefix) {
        final String gateway = firstHostOf(network.getCidr());
        if (gateway == null) {
            // IPv6 or an unparseable CIDR: no ICMP probe is attempted. Say so rather than
            // pretending the prefix was proved.
            logger.warn("DNS association for network {} skipped the routing probe: CIDR '{}' is not IPv4.",
                    network.getUuid(), network.getCidr());
            return;
        }
        final String ping = pingBinary();
        if (ping == null) {
            throw new CloudRuntimeException("Routing probe unavailable: no ping binary on this management server. "
                    + "Install ping, or set " + prefix + "rib=required with a RIB oracle.");
        }
        try {
            final ProcessBuilder pb = new ProcessBuilder(ping, "-c", "2", "-W", "1", gateway);
            pb.redirectErrorStream(true);
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            final Process process = pb.start();
            if (!process.waitFor(6, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new CloudRuntimeException("Network " + network.getUuid() + " gateway " + gateway
                        + " did not answer within 6s from this management server; the prefix is not routed here.");
            }
            if (process.exitValue() != 0) {
                throw new CloudRuntimeException("Network " + network.getUuid() + " gateway " + gateway
                        + " is unreachable from this management server; the prefix is not routed here. "
                        + "Set " + prefix + "rib=required to use BGP proof instead.");
            }
            logger.info("DNS association routing probe passed for network {} (gateway {}).", network.getUuid(), gateway);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CloudRuntimeException("Routing probe was interrupted; association was not performed.");
        } catch (IOException e) {
            throw new CloudRuntimeException("Routing probe could not run (" + e.getClass().getSimpleName() + ").");
        }
    }

    private static String pingBinary() {
        for (String candidate : new String[] {"/usr/bin/ping", "/bin/ping", "/sbin/ping"}) {
            if (new File(candidate).canExecute()) {
                return candidate;
            }
        }
        return null;
    }

    /** First usable host of an IPv4 CIDR, e.g. 203.0.113.0/24 becomes 203.0.113.1. */
    static String firstHostOf(final String cidr) {
        if (StringUtils.isBlank(cidr) || !cidr.contains("/")) {
            return null;
        }
        final String[] parts = cidr.trim().split("/");
        final String[] octets = parts[0].split("\\.");
        if (parts.length != 2 || octets.length != 4) {
            return null;
        }
        try {
            final int prefix = Integer.parseInt(parts[1]);
            if (prefix < 0 || prefix > 32) {
                return null;
            }
            long value = 0;
            for (String octet : octets) {
                final int o = Integer.parseInt(octet);
                if (o < 0 || o > 255) {
                    return null;
                }
                value = (value << 8) | o;
            }
            final long mask = prefix == 0 ? 0L : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
            final long first = (value & mask) + 1;
            if (first > 0xFFFFFFFEL) {
                return null;
            }
            return String.format("%d.%d.%d.%d", (first >> 24) & 0xFF, (first >> 16) & 0xFF,
                    (first >> 8) & 0xFF, first & 0xFF);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    void enforceRootAdminOnly(Long callerId) {
        if (!accountMgr.isRootAdmin(callerId)) {
            throw new PermissionDeniedException("This API can only be called by root admin");
        }
    }
}

// Modifications Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai).
// Modified from Apache CloudStack; the original work is licensed to the ASF under the Apache License 2.0.
