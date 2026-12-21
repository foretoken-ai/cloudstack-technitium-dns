/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
 * Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
 */
package org.apache.cloudstack.dns.technitium;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.apache.cloudstack.dns.DnsProvider;
import org.apache.cloudstack.dns.DnsProviderType;
import org.apache.cloudstack.dns.DnsRecord;
import org.apache.cloudstack.dns.DnsServer;
import org.apache.cloudstack.dns.DnsZone;
import org.apache.cloudstack.dns.exception.DnsAuthenticationException;
import org.apache.cloudstack.dns.exception.DnsConflictException;
import org.apache.cloudstack.dns.exception.DnsOperationException;
import org.apache.cloudstack.dns.exception.DnsProviderException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import com.cloud.utils.component.AdapterBase;
import com.cloud.utils.db.GlobalLock;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.concurrent.ConcurrentHashMap;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

public class TechnitiumProvider extends AdapterBase implements DnsProvider {

    private static final Logger LOG = LogManager.getLogger(TechnitiumProvider.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final int CONNECT_TIMEOUT_MS = 5_000;
    private static final int READ_TIMEOUT_MS = 10_000;
    /** Hard cap on a response body. A hostile or broken server must not exhaust management-server heap. */
    private static final int MAX_BODY_BYTES = 512 * 1024;
    private static final int DEFAULT_TTL = 3600;

    // Stable, secret-free provisioning outcomes consumed by the CloudStack manager.
    static final String DNS_PROVISION_PROFILE_REFUSED = "DNS_PROVISION_PROFILE_REFUSED";
    static final String DNS_PROVISION_CATALOG_UNAVAILABLE = "DNS_PROVISION_CATALOG_UNAVAILABLE";
    static final String DNS_PROVISION_CREATE_FAILED = "DNS_PROVISION_CREATE_FAILED";
    static final String DNS_PROVISION_MEMBERSHIP_FAILED = "DNS_PROVISION_MEMBERSHIP_FAILED";
    static final String DNS_PROVISION_OWNERSHIP_FAILED = "DNS_PROVISION_OWNERSHIP_FAILED";
    static final String DNS_PROVISION_AUTHORITY_FAILED = "DNS_PROVISION_AUTHORITY_FAILED";
    static final String DNS_PROVISION_TRANSPORT_FAILED = "DNS_PROVISION_TRANSPORT_FAILED";
    static final String DNS_PROVISION_ALLOCATION_FAILED = "DNS_PROVISION_ALLOCATION_FAILED";

    /** Detail key that permits plaintext http. Default-deny; the opt-in is explicit and logged. */
    public static final String DETAIL_ALLOW_INSECURE_HTTP = "allow_insecure_http";

    /**
     * Detail key naming the JSON RIB oracle (F3). Server-level, because one router's RIB serves
     * every BGP-routed zone on that server.
     */
    public static final String DETAIL_BGP_RIB_URL = "bgp_rib_url";

    /** Comma-separated hostnames/IPs permitted for the RIB oracle; required when RIB is used. */
    public static final String DETAIL_BGP_RIB_ALLOWED_HOSTS = "bgp_rib_allowed_hosts";

    /** Detail key capping the age of a RIB snapshot, in seconds. Default 120. */
    public static final String DETAIL_BGP_RIB_MAX_AGE = "bgp_rib_max_age";

    /**
     * Per-zone setting {@code zone.<canonicalZoneName>.rib}. The only understood value is
     * {@code required}; anything else is a refusal, never a silent "off".
     */
    public static final String ZONE_SETTING_RIB = "rib";

    private static final int RIB_CONNECT_TIMEOUT_MS = 2_000;
    private static final int RIB_READ_TIMEOUT_MS = 3_000;
    private static final int DEFAULT_RIB_MAX_AGE_SECONDS = 120;
    /** A snapshot dated further ahead than this is a clock fault, not a fresh snapshot. */
    private static final long RIB_MAX_SKEW_MS = 60_000L;

    /** Networks the provider must never contact, whatever the configuration says. */
    private static final String MANAGEMENT_NETWORK_PREFIX = "10.20.";

    private final AuthoritativeDnsVerifier authoritativeDnsVerifier;

    /** Spring constructor. Catalog provisioning uses direct authority evidence by default. */
    public TechnitiumProvider() {
        this(new AuthoritativeDnsVerifier());
    }

    /** Test seam for the bounded direct-authority verifier. */
    TechnitiumProvider(final AuthoritativeDnsVerifier authoritativeDnsVerifier) {
        if (authoritativeDnsVerifier == null) {
            throw new IllegalArgumentException("authoritative DNS verifier is required");
        }
        this.authoritativeDnsVerifier = authoritativeDnsVerifier;
    }

    private static DnsOperationException provisioningFailure(final String code) {
        return new DnsOperationException(code);
    }

    private static boolean isTransportFailure(final Throwable failure) {
        Throwable current = failure;
        while (current != null) {
            if (current instanceof DnsAuthenticationException || current instanceof IOException) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    private static String provisioningCode(final Throwable failure, final String fallback) {
        if (isTransportFailure(failure)) {
            return DNS_PROVISION_TRANSPORT_FAILED;
        }
        if (failure != null) {
            final String message = failure.getMessage();
            if (DNS_PROVISION_PROFILE_REFUSED.equals(message)
                    || DNS_PROVISION_CATALOG_UNAVAILABLE.equals(message)
                    || DNS_PROVISION_CREATE_FAILED.equals(message)
                    || DNS_PROVISION_MEMBERSHIP_FAILED.equals(message)
                    || DNS_PROVISION_OWNERSHIP_FAILED.equals(message)
                    || DNS_PROVISION_AUTHORITY_FAILED.equals(message)
                    || DNS_PROVISION_TRANSPORT_FAILED.equals(message)
                    || DNS_PROVISION_ALLOCATION_FAILED.equals(message)) {
                return message;
            }
        }
        return fallback;
    }

    @Override
    public DnsProviderType getProviderType() {
        return DnsProviderType.Technitium;
    }

    // ------------------------------------------------------------------ validation

    @Override
    public void validate(final DnsServer server) throws Exception {
        requirePrivateServer(server);
        // A real round trip: proves the endpoint, the transport and the credential.
        listZones(server);
        LOG.info("technitium: validated server '{}' at {}", server.getName(), hostOf(server));
    }

    @Override
    public String validateAndResolveServer(final DnsServer server) throws Exception {
        validate(server);
        // Technitium has no multi-server identifier; the endpoint itself is the identity.
        return hostOf(server);
    }

    // PUBLIC SERVER REFUSAL. A public row lets other accounts create
    // zones using this server's token, which converts tenant confinement into a shared namespace.
    // Refuse it at every provider entry point that could contact the server.
    private static boolean isPublicServer(final DnsServer server) {
        return server != null && server.getPublicServer();
    }

    private static void requirePrivateServer(final DnsServer server) throws DnsOperationException {
        if (isPublicServer(server)) {
            throw new DnsOperationException("technitium: public DNS servers are not supported by this provider");
        }
    }

    // ------------------------------------------------------------------ zones

    @Override
    public boolean dnsZoneExists(final DnsServer server, final DnsZone zone) {
        if (isPublicServer(server) || zone == null || zone.getName() == null) {
            return false;
        }
        try {
            return remoteZoneExists(server, zone);
        } catch (Exception e) {
            // dnsZoneExists cannot throw by contract. Refuse to guess: log and report absent,
            // which callers treat as "create it" rather than "it is fine".
            LOG.warn("technitium: zone lookup failed for {}: {}", zone.getName(), e.getMessage());
            return false;
        }
    }

    private boolean remoteZoneExists(final DnsServer server, final DnsZone zone) throws Exception {
        final String wanted = normalise(zone.getName());
        for (String name : listZones(server)) {
            if (normalise(name).equals(wanted)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public String provisionZone(final DnsServer server, final DnsZone zone) throws DnsProviderException {
        final String name;
        final List<String> configuredNameServers;
        final TechnitiumProvisioningProfile profile;
        try {
            requirePrivateServer(server);
            name = zoneName(zone);
            configuredNameServers = server == null ? null : server.getNameServers();
            profile = provisioningProfileOf(server, configuredNameServers);
            if (profile.mode() == TechnitiumProvisioningProfile.Mode.IMPORT_ONLY) {
                throw provisioningFailure(DNS_PROVISION_PROFILE_REFUSED);
            }
            if (nameserversOf(configuredNameServers).isEmpty()) {
                throw provisioningFailure(DNS_PROVISION_PROFILE_REFUSED);
            }
        } catch (DnsProviderException e) {
            throw provisioningFailure(provisioningCode(e, DNS_PROVISION_PROFILE_REFUSED));
        } catch (Exception e) {
            throw provisioningFailure(provisioningCode(e, DNS_PROVISION_PROFILE_REFUSED));
        }

        final String ns = nameserversOf(configuredNameServers);
        final boolean catalogMode = profile.mode() == TechnitiumProvisioningProfile.Mode.CATALOG;
        final String catalog = profile.catalogZone();
        boolean createdByThisInvocation = false;
        try {
            // Never converge or adopt a pre-existing remote zone. Explicit imports
            // use createDnsZone existing=true and never call this method.
            try {
                if (remoteZoneExists(server, zone)) {
                    throw provisioningFailure(DNS_PROVISION_CREATE_FAILED);
                }
            } catch (DnsProviderException e) {
                throw provisioningFailure(provisioningCode(e, DNS_PROVISION_CREATE_FAILED));
            } catch (Exception e) {
                throw provisioningFailure(provisioningCode(e, DNS_PROVISION_CREATE_FAILED));
            }

            if (catalogMode) {
                try {
                    verifyCatalogPreflight(server, catalog);
                } catch (DnsProviderException e) {
                    throw provisioningFailure(provisioningCode(e, DNS_PROVISION_CATALOG_UNAVAILABLE));
                } catch (Exception e) {
                    throw provisioningFailure(provisioningCode(e, DNS_PROVISION_CATALOG_UNAVAILABLE));
                }
            }

            final Map<String, String> params = new LinkedHashMap<>();
            params.put("zone", name);
            params.put("type", "Primary");
            params.put("primaryNameServerAddresses", ns);
            if (catalogMode) {
                params.put("catalog", catalog);
            }

            final JsonNode r;
            try {
                r = call(server, "POST", "/api/zones/create", params);
            } catch (Exception e) {
                throw provisioningFailure(provisioningCode(e, DNS_PROVISION_CREATE_FAILED));
            }
            if ("error".equals(r.path("status").asText())) {
                throw provisioningFailure(DNS_PROVISION_CREATE_FAILED);
            }
            final String createdDomain = r.path("response").path("domain").asText("");
            // The create response did not identify the requested zone.
            if (createdDomain.isEmpty() || !name.equals(normalise(createdDomain))) {
                throw provisioningFailure(DNS_PROVISION_CREATE_FAILED);
            }
            // Only this exact create response authorizes compensation.
            createdByThisInvocation = true;

            if (catalogMode) {
                try {
                    verifyCatalogMembership(server, name, catalog);
                } catch (DnsProviderException e) {
                    throw provisioningFailure(provisioningCode(e, DNS_PROVISION_MEMBERSHIP_FAILED));
                } catch (Exception e) {
                    throw provisioningFailure(provisioningCode(e, DNS_PROVISION_MEMBERSHIP_FAILED));
                }
            }
            try {
                applyZoneOptions(server, name, ns);
                ensureApexNs(server, name, ns);
            } catch (DnsProviderException e) {
                throw provisioningFailure(provisioningCode(e, DNS_PROVISION_CREATE_FAILED));
            } catch (Exception e) {
                throw provisioningFailure(provisioningCode(e, DNS_PROVISION_CREATE_FAILED));
            }

            final OwnershipReference reference = ZoneOwnership.newReference(OWNERSHIP_RANDOM);
            try {
                writeOwnershipMarker(server, zone, reference);
                verifyOwnershipRoundTrip(server, zone, reference);
            } catch (DnsProviderException e) {
                throw provisioningFailure(provisioningCode(e, DNS_PROVISION_OWNERSHIP_FAILED));
            } catch (Exception e) {
                throw provisioningFailure(provisioningCode(e, DNS_PROVISION_OWNERSHIP_FAILED));
            }
            if (catalogMode) {
                try {
                    verifyAuthoritativeReplication(name, profile, ZoneOwnership.marker(reference,
                            ownershipIdentity(server, zone)).encode());
                } catch (DnsProviderException e) {
                    throw provisioningFailure(provisioningCode(e, DNS_PROVISION_AUTHORITY_FAILED));
                } catch (Exception e) {
                    throw provisioningFailure(provisioningCode(e, DNS_PROVISION_AUTHORITY_FAILED));
                }
            }
            LOG.info("technitium: provisionZone completed");
            return reference.encode();
        } catch (DnsProviderException e) {
            if (createdByThisInvocation) {
                compensateProvision(server, name);
            }
            throw e;
        } catch (Exception e) {
            if (createdByThisInvocation) {
                compensateProvision(server, name);
            }
            throw provisioningFailure(provisioningCode(e, DNS_PROVISION_CREATE_FAILED));
        }
    }

    @Override
    public void deleteZone(final DnsServer server, final DnsZone zone) throws DnsProviderException {
        requirePrivateServer(server);
        final String name = zoneName(zone);
        final GlobalLock lock = acquireOwnershipLock(zone, "delete");
        try {
            if (!remoteZoneExists(server, zone)) {
                LOG.info("technitium: delete zone {} -> already absent", name);
                return;
            }
            requireDestructiveOwnership(server, zone, "delete");
            final Map<String, String> params = new LinkedHashMap<>();
            params.put("zone", name);
            final JsonNode r = call(server, "POST", "/api/zones/delete", params);
            if ("error".equals(r.path("status").asText())) {
                final String msg = r.path("errorMessage").asText();
                if (msg != null && msg.toLowerCase().contains("no such zone")) {
                    LOG.info("technitium: delete zone {} -> already absent", name);
                    return;
                }
                LOG.warn("technitium: delete zone {} REFUSED: {}", name, sanitize(msg));
                throw new DnsOperationException(sanitize(msg));
            }
            LOG.warn("technitium: DELETED zone {} and all of its records (requested through CloudStack)", name);
        } catch (DnsProviderException e) {
            throw e;
        } catch (Exception e) {
            throw new DnsOperationException("technitium deleteZone failed: " + e.getClass().getSimpleName());
        } finally {
            lock.unlock();
            lock.releaseRef();
        }
    }

    @Override
    public void updateZone(final DnsServer server, final DnsZone zone) throws DnsProviderException {
        requirePrivateServer(server);
        final String name = zoneName(zone);
        final GlobalLock lock = acquireOwnershipLock(zone, "update");
        try {
            // Verification precedes every early return and remote mutation.
            requireDestructiveOwnership(server, zone, "update");
            final String ns = nameserversOf(server == null ? null : server.getNameServers());
            if (ns.isEmpty()) {
                LOG.info("technitium: updateZone {} -> no nameservers configured, nothing to converge", name);
                return;
            }
            applyZoneOptions(server, name, ns);
            LOG.info("technitium: updateZone {} converged (transfer/notify, NS {})", name, ns);
        } finally {
            lock.unlock();
            lock.releaseRef();
        }
    }

    // ------------------------------------------------------------------ ownership marker


    /** Make the apex NS set exactly match the configured nameservers, or fail provisioning. */
    private void ensureApexNs(final DnsServer server, final String zoneName, final String nsList)
            throws DnsProviderException {
        final List<String> desired = new ArrayList<>();
        for (String value : nsList.split(",")) {
            if (!value.trim().isEmpty()) {
                desired.add(normalise(value));
            }
        }
        if (desired.isEmpty()) {
            throw new DnsOperationException("technitium: no usable authoritative nameserver was configured");
        }

        final Map<String, String> base = new LinkedHashMap<>();
        base.put("zone", zoneName);
        base.put("domain", zoneName);
        base.put("type", "NS");
        try {
            final List<String> current = readRecordValues(server, base, "NS");
            for (String existing : current) {
                if (!desired.contains(existing)) {
                    final Map<String, String> del = new LinkedHashMap<>(base);
                    del.put("nameServer", existing);
                    requireOk(call(server, "POST", "/api/zones/records/delete", del),
                            "remove an unexpected apex NS record");
                }
            }
            for (String wanted : desired) {
                if (!current.contains(wanted)) {
                    final Map<String, String> add = new LinkedHashMap<>(base);
                    add.put("nameServer", wanted);
                    add.put("ttl", "3600");
                    final JsonNode response = call(server, "POST", "/api/zones/records/add", add);
                    if ("error".equals(response.path("status").asText())
                            && !response.path("errorMessage").asText("").toLowerCase().contains("already exists")) {
                        requireOk(response, "add a required apex NS record");
                    }
                }
            }
            final List<String> verified = readRecordValues(server, base, "NS");
            if (!new java.util.HashSet<>(verified).equals(new java.util.HashSet<>(desired))) {
                throw provisioningFailure(DNS_PROVISION_CREATE_FAILED);
            }
            LOG.info("technitium: apex NS set verified");
        } catch (DnsProviderException e) {
            throw e;
        } catch (Exception e) {
            throw provisioningFailure(provisioningCode(e, DNS_PROVISION_CREATE_FAILED));
        }
    }

    private List<String> readRecordValues(final DnsServer server, final Map<String, String> params,
                                          final String expectedType) throws Exception {
        final JsonNode response = call(server, "GET", "/api/zones/records/get", params);
        requireOk(response, "read DNS records");
        final List<String> values = new ArrayList<>();
        final JsonNode records = response.path("response").path("records");
        if (records.isArray()) {
            for (JsonNode record : records) {
                final String type = record.path("type").asText("");
                if (!type.isEmpty() && !expectedType.equalsIgnoreCase(type)) {
                    continue;
                }
                final String value = valueOf(record.path("rData"));
                if (value != null) {
                    values.add(normalise(value));
                }
            }
        }
        return values;
    }

    private static void requireOk(final JsonNode response, final String operation)
            throws DnsProviderException {
        if (response == null || !"ok".equals(response.path("status").asText())) {
            throw new DnsOperationException("technitium: provider could not " + operation);
        }
    }

    /** Write and later verify the ownership marker; failure is fatal to provisioning. */
    private void writeOwnershipMarker(final DnsServer server, final DnsZone zone,
                                      final OwnershipReference reference) throws Exception {
        final String zoneName = zoneName(zone);
        final String value = ZoneOwnership.marker(reference, ownershipIdentity(server, zone)).encode();
        final Map<String, String> params = new LinkedHashMap<>();
        params.put("zone", zoneName);
        params.put("domain", OwnershipMarker.recordName(zoneName));
        params.put("type", "TXT");
        params.put("ttl", String.valueOf(OwnershipMarker.TTL_SECONDS));
        params.put("text", value);
        // A marker failure is FATAL, not best-effort. The previous implementation logged and
        // returned, which left a zone that existed but could never prove itself.
        final JsonNode r = call(server, "POST", "/api/zones/records/add", params);
        if ("error".equals(r.path("status").asText())) {
            final String msg = r.path("errorMessage").asText("");
            if (!msg.toLowerCase().contains("already exists")) {
                throw provisioningFailure(DNS_PROVISION_OWNERSHIP_FAILED);
            }
        }
        LOG.info("technitium: ownership marker write completed");
    }

    /** The configured DNS-server nameservers as a comma-separated list, or "" when unset. */
    private static String nameserversOf(final List<String> ns) {
        if (ns == null || ns.isEmpty()) {
            return "";
        }
        final StringBuilder sb = new StringBuilder();
        for (final String n : ns) {
            if (n == null || n.trim().isEmpty()) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(n.trim());
        }
        return sb.toString();
    }

    /** Apply restrictive transfer/notify settings, or fail the zone operation. */
    private void applyZoneOptions(final DnsServer server, final String zoneName, final String nsList)
            throws DnsProviderException {
        final Map<String, String> opts = new LinkedHashMap<>();
        opts.put("zone", zoneName);
        opts.put("zoneTransfer", "AllowOnlyZoneNameServers");
        opts.put("notify", "ZoneNameServers");
        try {
            requireOk(call(server, "POST", "/api/zones/options/set", opts), "apply zone transfer options");
            LOG.info("technitium: zone options verified");
        } catch (DnsProviderException e) {
            throw e;
        } catch (Exception e) {
            throw provisioningFailure(provisioningCode(e, DNS_PROVISION_CREATE_FAILED));
        }
    }

    // ------------------------------------------------------------------ provisioning profile and catalog proof

    /**
     * Read only the provisioning-profile namespace before provisioning performs any HTTP work.
     * Other DNS-server details continue to belong to their independent controls and are not profile
     * aliases. In particular, there is no compatibility input for the former catalog detail.
     */
    private static TechnitiumProvisioningProfile provisioningProfileOf(final DnsServer server,
            final List<String> configuredNameServers) throws DnsProviderException {
        final Map<String, String> details = new LinkedHashMap<>();
        final String[] keys = new String[] {
                TechnitiumProvisioningProfile.DETAIL_MODE,
                TechnitiumProvisioningProfile.DETAIL_CATALOG_ZONE,
                TechnitiumProvisioningProfile.DETAIL_REPLICATION_VERIFY,
                TechnitiumProvisioningProfile.DETAIL_REPLICATION_TIMEOUT_SECONDS
        };
        for (final String key : keys) {
            final String value = server == null ? null : server.getDetail(key);
            if (value != null) {
                details.put(key, value);
            }
        }
        try {
            return TechnitiumProvisioningProfile.parse(details, configuredNameServers);
        } catch (final IllegalArgumentException e) {
            throw provisioningFailure(DNS_PROVISION_PROFILE_REFUSED);
        }
    }

    /** Prove that the explicitly configured catalog is an exact canonical Catalog zone. */
    private void verifyCatalogPreflight(final DnsServer server, final String catalog)
            throws DnsProviderException {
        try {
            final JsonNode root = call(server, "GET", "/api/zones/list", null);
            requireOk(root, "read configured catalog zone");
            final JsonNode zones = root.path("response").path("zones");
            if (zones.isArray()) {
                for (final JsonNode candidate : zones) {
                    if (catalog.equals(candidate.path("name").asText(""))
                            && "Catalog".equals(candidate.path("type").asText(""))) {
                        return;
                    }
                }
            }
            throw provisioningFailure(DNS_PROVISION_CATALOG_UNAVAILABLE);
        } catch (final DnsProviderException e) {
            throw e;
        } catch (final Exception e) {
            throw provisioningFailure(provisioningCode(e, DNS_PROVISION_CATALOG_UNAVAILABLE));
        }
    }

    /**
     * Prove the member zone is actually in the configured catalog by reading it back from the
     * same configured endpoint. Direct authority proof is performed separately after marker proof.
     */
    private void verifyCatalogMembership(final DnsServer server, final String zoneName, final String catalog)
            throws DnsProviderException {
        try {
            final Map<String, String> params = new LinkedHashMap<>();
            params.put("zone", zoneName);
            final JsonNode r = call(server, "GET", "/api/zones/options/get", params);
            requireOk(r, "read catalog membership");
            final String actual = r.path("response").path("catalog").asText("");
            if (!catalog.equals(normalise(actual))) {
                throw provisioningFailure(DNS_PROVISION_MEMBERSHIP_FAILED);
            }
        } catch (final DnsProviderException e) {
            throw e;
        } catch (final Exception e) {
            throw provisioningFailure(provisioningCode(e, DNS_PROVISION_MEMBERSHIP_FAILED));
        }
    }

    /** Require all configured authorities to serve both SOA and the exact ownership marker. */
    private void verifyAuthoritativeReplication(final String zoneName,
            final TechnitiumProvisioningProfile profile, final String marker) throws DnsProviderException {
        try {
            authoritativeDnsVerifier.verify(zoneName, profile.authorities(), marker,
                    profile.replicationTimeoutSeconds());
        } catch (final AuthoritativeDnsVerifier.VerificationException e) {
            throw provisioningFailure(DNS_PROVISION_AUTHORITY_FAILED);
        } catch (final IllegalArgumentException e) {
            throw provisioningFailure(DNS_PROVISION_AUTHORITY_FAILED);
        }
    }

    // ------------------------------------------------------------------ records

    @Override
    public String addRecord(final DnsServer server, final DnsZone zone, final DnsRecord record) throws DnsProviderException {
        return addRecord(server, zone, record, null);
    }

    /**
     * @param rib a RIB snapshot that {@link #updateRecord} already fetched and proved, or null to
     *            fetch one when the zone requires RIB enforcement. Passing it avoids a second
     *            fetch and closes the window in which the RIB could change between the gate that
     *            protects the delete and the write that follows it.
     */
    private String addRecord(final DnsServer server, final DnsZone zone, final DnsRecord record,
                             final Rib rib) throws DnsProviderException {
        requirePrivateServer(server);
        String zoneName = zoneName(zone);
        String rawName = record.getName();
        String fqdn = qualify(requireName(record), zoneName);
        requireNotReserved(zoneName, fqdn);
        String type = requireType(record);
        List<String> values = requireValues(record);

        // CONTAINMENT: relative names are qualified into this zone; an explicitly
        // rooted name pointing elsewhere is refused.
        requireWithinZone(rawName, zoneName);

        // BGP PROOF (F3): in a RIB-enforcing zone every published address must be covered by a
        // prefix the router has LEARNED OVER BGP. Runs before the write loop, so a refusal cannot
        // leave a partially written record behind.
        if (isAddressType(type) && requiresRib(server, zone)) {
            // RIB ENFORCEMENT IS OPT-IN (zone.<uuid>.rib=required).
            // requireAdvertised() fails closed when bgp_rib_url is unset, so calling it
            // unconditionally would refuse EVERY record write on an estate that has not
            // configured a RIB oracle — turning a security control into a DNS outage. It runs
            // only when the zone explicitly opts in with `zone.<zone>.rib=required`, which the
            // F2 manager policy is meant to enforce at association time.
            if ("required".equals(zoneSetting(server, zone, "rib"))) {
                requireAdvertised(rib != null ? rib : fetchRib(server), type, values, zoneName,
                        zoneSetting(server, zone, "allow"));
            }
        }

        int ttl = clampTtl(server, zone, record.getTtl() > 0 ? record.getTtl() : DEFAULT_TTL);

        // Run every non-mutating authorization check before the first write. This also protects
        // updateRecord(), which validates here before it deletes the old value.
        for (String value : values) {
            requireAllowedAddress(server, zone, type, value);
        }

        final List<String> existing;
        try {
            existing = resolveValues(server, zoneName, fqdn, type, null);
        } catch (DnsProviderException e) {
            throw e;
        } catch (Exception e) {
            throw new DnsOperationException("technitium: could not compare the existing record before write");
        }
        for (String value : existing) {
            if (!values.contains(value)) {
                throw new DnsConflictException("technitium: record " + fqdn + " " + type
                        + " already exists with a different value; refusing to overwrite it");
            }
        }

        int created = 0;
        int present = 0;
        List<String> written = new ArrayList<>();
        for (String value : values) {
            if (existing.contains(value)) {
                present++;
                continue;
            }

            Map<String, String> params = new LinkedHashMap<>();
            params.put("zone", zoneName);
            params.put("domain", fqdn);
            params.put("type", type);
            params.put("ttl", String.valueOf(ttl));
            putValue(params, type, value);

            try {
                JsonNode r = call(server, "POST", "/api/zones/records/add", params);
                if ("error".equals(r.path("status").asText())) {
                    String msg = r.path("errorMessage").asText();
                    if (msg != null && msg.toLowerCase().contains("already exists")) {
                        // A concurrent writer may have added the same value after our preflight.
                        // Re-read; only an exact desired-value set is idempotent success.
                        final List<String> observed = resolveValues(server, zoneName, fqdn, type, null);
                        if (observed.contains(value) && values.containsAll(observed)) {
                            present++;
                            continue;
                        }
                        removeValuesQuietly(server, zoneName, fqdn, type, written);
                        throw new DnsConflictException("technitium: record " + fqdn + " " + type
                                + " conflicts with an existing value");
                    }
                    LOG.warn("technitium: add {} {} {} REFUSED: {}", type, fqdn, value, sanitize(msg));
                    // COMPENSATION: this call may already have written earlier values.
                    // CloudStack answers a provider exception by rolling back its DB transaction,
                    // which discards the NIC bookkeeping but cannot un-write what we put in DNS —
                    // the record then outlives the VM with nothing left to clean it up. Undo our
                    // own partial work before failing.
                    removeValuesQuietly(server, zoneName, fqdn, type, written);
                    throw new DnsConflictException(sanitize(msg));
                }
                created++;
                written.add(value);
            } catch (DnsProviderException e) {
                throw e;
            } catch (Exception e) {
                LOG.warn("technitium: add {} {} {} FAILED: {}", type, fqdn, value, e.getClass().getSimpleName());
                removeValuesQuietly(server, zoneName, fqdn, type, written);
                throw new DnsOperationException("technitium addRecord failed: " + e.getClass().getSimpleName());
            }
        }
        LOG.info("technitium: add {} {} -> {} created, {} already present (zone {})",
                type, fqdn, created, present, zoneName);
        return fqdn;
    }

    @Override
    public List<DnsRecord> listRecords(final DnsServer server, final DnsZone zone) throws DnsProviderException {
        requirePrivateServer(server);
        String zoneName = zoneName(zone);
        Map<String, String> params = new LinkedHashMap<>();
        params.put("zone", zoneName);
        params.put("domain", zoneName);
        params.put("listZone", "true");
        try {
            JsonNode r = call(server, "GET", "/api/zones/records/get", params);
            List<DnsRecord> out = new ArrayList<>();
            JsonNode records = r.path("response").path("records");
            if (records.isArray()) {
                for (JsonNode rec : records) {
                    DnsRecord transformed = toDnsRecord(rec);

                    if (transformed != null && OwnershipMarker.isReservedName(transformed.getName(), zoneName)) {

                        // RESERVED LABEL: the marker exists in DNS but is not a tenant record.

                        continue;

                    }
                    if (transformed != null) {
                        out.add(transformed);
                    }
                }
            }
            LOG.info("technitium: list zone {} -> {} record(s)", zoneName, out.size());
            return out;
        } catch (DnsProviderException e) {
            throw e;
        } catch (Exception e) {
            throw new DnsOperationException("technitium listRecords failed: " + e.getClass().getSimpleName());
        }
    }

    @Override
    public boolean dnsRecordExists(final DnsServer server, final DnsZone zone, final String name, final String type) throws DnsProviderException {
        requirePrivateServer(server);
        String zoneName = zoneName(zone);
        // An existence probe on the reserved name is an enumeration oracle; refuse it too.
        requireNotReserved(zoneName, qualify(name, zoneName));
        Map<String, String> params = new LinkedHashMap<>();
        params.put("zone", zoneName);
        params.put("domain", qualify(name, zoneName));
        params.put("type", type.toUpperCase());
        try {
            JsonNode r = call(server, "GET", "/api/zones/records/get", params);
            JsonNode records = r.path("response").path("records");
            boolean exists = records.isArray() && records.size() > 0;
            LOG.info("technitium: exists {} {} in {} -> {}", type, name, zoneName, exists);
            return exists;
        } catch (DnsProviderException e) {
            throw e;
        } catch (Exception e) {
            throw new DnsOperationException("technitium dnsRecordExists failed: " + e.getClass().getSimpleName());
        }
    }

    @Override
    public String updateRecord(final DnsServer server, final DnsZone zone, final DnsRecord record) throws DnsProviderException {
        // CloudStack 4.23 exposes DNS records as immutable resources. This method must therefore
        // never guess an old value from a request that carries only the desired value. addRecord
        // performs full policy and conflict validation and succeeds only for an exact idempotent
        // match or an empty RRset. A real replacement must be expressed as an exact-value delete
        // followed by an add by the lifecycle manager that knows both values.
        return addRecord(server, zone, record, null);
    }

    @Override
    public String deleteRecord(final DnsServer server, final DnsZone zone, final DnsRecord record) throws DnsProviderException {
        requirePrivateServer(server);
        String zoneName = zoneName(zone);
        String fqdn = qualify(requireName(record), zoneName);
        requireNotReserved(zoneName, fqdn);
        String type = requireType(record);

        try {
            // Technitium identifies a record by name AND value. CloudStack's deleteDnsRecord may
            // pass only name and type, so the current values are read first. This enforces
            // A name-only match never deletes something the caller did not name.
            List<String> values = resolveValues(server, zoneName, fqdn, type, record);
            if (values.isEmpty()) {
                LOG.info("technitium: delete {} {} -> nothing matched, already absent", type, fqdn);
                return fqdn;
            }

            int removed = 0;
            for (String value : values) {
                Map<String, String> params = new LinkedHashMap<>();
                params.put("zone", zoneName);
                params.put("domain", fqdn);
                params.put("type", type);
                putValue(params, type, value);

                JsonNode r = call(server, "POST", "/api/zones/records/delete", params);
                if ("error".equals(r.path("status").asText())) {
                    String msg = r.path("errorMessage").asText();
                    if (isAbsence(msg)) {
                        // Idempotent delete, and the one condition that must never abort a
                        // caller's transaction — the framework deletes the absent address family
                        // on every single registration.
                        LOG.debug("technitium: delete {} {} {} -> nothing to delete ({})",
                                type, fqdn, value, sanitize(msg));
                        continue;
                    }
                    LOG.warn("technitium: delete {} {} {} REFUSED: {}", type, fqdn, value, sanitize(msg));
                    throw new DnsOperationException(sanitize(msg));
                }
                removed++;
            }
            LOG.info("technitium: delete {} {} -> {} of {} value(s) removed from zone {}",
                    type, fqdn, removed, values.size(), zoneName);
            return fqdn;
        } catch (DnsProviderException e) {
            throw e;
        } catch (Exception e) {
            throw new DnsOperationException("technitium deleteRecord failed: " + e.getClass().getSimpleName());
        }
    }

    /**
     * Every value a record currently holds. Supplied by the caller when known; otherwise read
     * from the server. An empty list means "no such record", which callers treat as already
     * absent rather than as a failure.
     */
    private List<String> resolveValues(final DnsServer server, final String zoneName, final String fqdn,
                                       final String type, final DnsRecord record) throws Exception {
        List<String> supplied = record == null ? null : record.getContents();
        if (supplied != null && !supplied.isEmpty()) {
            return requireValues(record);
        }
        Map<String, String> params = new LinkedHashMap<>();
        params.put("zone", zoneName);
        params.put("domain", fqdn);
        params.put("type", type);
        JsonNode r = call(server, "GET", "/api/zones/records/get", params);
        List<String> out = new ArrayList<>();
        JsonNode records = r.path("response").path("records");
        if (records.isArray()) {
            for (JsonNode rec : records) {
                // Filter by type client-side. Technitium's records/get can return records of a
                // different type for the same name, and the framework asks us to delete an AAAA
                // record (null contents) for every IPv4-only VM. Without this filter an IPv4
                // address is handed to an AAAA delete and Technitium refuses the whole
                // transaction with "Invalid IP address family."
                String recType = rec.path("type").asText("");
                if (!recType.isEmpty() && !recType.equalsIgnoreCase(type)) {
                    continue;
                }
                String v = valueOf(rec.path("rData"));
                if (v != null && familyMatches(type, v)) {
                    out.add(v);
                }
            }
        }
        return out;
    }

    /**
     * Render one Technitium rData object as the single content string CloudStack models.
     * MX and SRV are multi-field in Technitium but a space-separated string in DNS text form.
     */
    private static String valueOf(final JsonNode rData) {
        for (String field : new String[] {"ipAddress", "cname", "ptrName", "nameServer", "text"}) {
            JsonNode v = rData.get(field);
            if (v != null && !v.asText().isEmpty()) {
                return v.asText();
            }
        }
        if (rData.has("exchange")) {
            return rData.path("preference").asText() + " " + rData.path("exchange").asText();
        }
        if (rData.has("target")) {
            return rData.path("priority").asText() + " " + rData.path("weight").asText()
                    + " " + rData.path("port").asText() + " " + rData.path("target").asText();
        }
        return null;
    }

    // ------------------------------------------------------------------ record mapping

    private static void putValue(final Map<String, String> params, final String type, final String value) {
        switch (type) {
            case "A":
            case "AAAA":
                params.put("ipAddress", value);
                break;
            case "CNAME":
                params.put("cname", value);
                break;
            case "PTR":
                params.put("ptrName", value);
                break;
            case "NS":
                params.put("nameServer", value);
                break;
            case "TXT":
                params.put("text", value);
                break;
            case "MX": {
                // CloudStack models MX content as a single string: "<preference> <exchange>".
                String[] parts = value.trim().split("\\s+", 2);
                if (parts.length != 2 || !parts[0].matches("\\d+")) {
                    throw new IllegalArgumentException(
                            "technitium: MX value must be '<preference> <exchange>', got '" + value + "'");
                }
                params.put("preference", parts[0]);
                params.put("exchange", parts[1]);
                break;
            }
            case "SRV": {
                // "<priority> <weight> <port> <target>"
                String[] parts = value.trim().split("\\s+", 4);
                if (parts.length != 4) {
                    throw new IllegalArgumentException(
                            "technitium: SRV value must be '<priority> <weight> <port> <target>', got '" + value + "'");
                }
                params.put("priority", parts[0]);
                params.put("weight", parts[1]);
                params.put("port", parts[2]);
                params.put("target", parts[3]);
                break;
            }
            default:
                throw new IllegalArgumentException("technitium: record type " + type + " is not supported by this build");
        }
    }

    private static DnsRecord toDnsRecord(final JsonNode rec) {
        String type = rec.path("type").asText("");
        String name = rec.path("name").asText("");
        int ttl = rec.path("ttl").asInt(DEFAULT_TTL);
        if (name.isEmpty() || type.isEmpty()) {
            return null;
        }
        DnsRecord.RecordType recordType;
        try {
            recordType = DnsRecord.RecordType.valueOf(type.toUpperCase());
        } catch (IllegalArgumentException e) {
            return null; // a type this framework does not model (SOA, CAA, ...)
        }
        List<String> contents = new ArrayList<>();
        String rendered = valueOf(rec.path("rData"));
        if (rendered != null) {
            contents.add(rendered);
        }
        if (contents.isEmpty()) {
            return null;
        }
        return new DnsRecord(name, recordType, contents, ttl);
    }

    private static String zoneName(final DnsZone zone) {
        if (zone == null || zone.getName() == null || zone.getName().trim().isEmpty()) {
            throw new IllegalArgumentException("technitium: zone name is required");
        }
        return normalise(zone.getName());
    }

    private static String requireName(final DnsRecord record) {
        if (record == null || record.getName() == null || record.getName().trim().isEmpty()) {
            throw new IllegalArgumentException("technitium: record name is required");
        }
        return normalise(record.getName());
    }

    private static String requireType(final DnsRecord record) {
        if (record == null || record.getType() == null) {
            throw new IllegalArgumentException("technitium: record type is required");
        }
        return record.getType().name();
    }

    /**
     * Every value the caller supplied. CloudStack models a record's contents as a list and
     * PowerDNS consumes it that way; refusing more than one value blocked the ordinary cases —
     * round-robin A, several NS, and multiple TXT on one name (SPF + DKIM + verification).
     *
     * Technitium's comma-separated multi-value syntax is avoided deliberately: TXT content may
     * itself contain commas, so one API call per value is both simpler to reason about and
     * correct for every type.
     */
    private static List<String> requireValues(final DnsRecord record) {
        List<String> contents = record.getContents();
        if (contents == null || contents.isEmpty()) {
            throw new IllegalArgumentException("technitium: record contents are required");
        }
        List<String> out = new ArrayList<>();
        for (String c : contents) {
            if (c != null && !c.trim().isEmpty()) {
                out.add(c.trim());
            }
        }
        if (out.isEmpty()) {
            throw new IllegalArgumentException("technitium: record contents are required");
        }
        return out;
    }

    // ------------------------------------------------------------------ transport

    private List<String> listZones(final DnsServer server) throws Exception {
        JsonNode root = call(server, "GET", "/api/zones/list", null);
        if (!"ok".equals(root.path("status").asText())) {
            throw new DnsOperationException("technitium: zones/list returned status=" + root.path("status").asText());
        }
        List<String> names = new ArrayList<>();
        JsonNode zones = root.path("response").path("zones");
        if (zones.isArray()) {
            for (JsonNode z : zones) {
                JsonNode n = z.get("name");
                if (n != null && !n.asText().isEmpty()) {
                    names.add(n.asText());
                }
            }
        }
        return names;
    }

    /**
     * One call path for every request. The token is always a header, never a query parameter —
     * Technitium's own documentation demonstrates {@code ?token=}, which lands in access logs.
     */
    /**
     * RESERVED LABEL.
     *
     * <p>{@code _cloudstack-owner} belongs to the ownership machinery, not to tenants. Without
     * this guard a tenant can delete the marker through the ordinary DNS record UI, because
     * CloudStack's delete-record command supplies only name and type and this provider then
     * resolves and deletes every matching value.
     */
    // ------------------------------------------------------------------ ownership (v2)

    /** Per-zone keys come from the platform CSPRNG, once per zone, never derived. */
    private static final java.security.SecureRandom OWNERSHIP_RANDOM = new java.security.SecureRandom();

    /**
     * What a marker is bound to: DNS-server row, owning account, canonical zone, CloudStack zone
     * type and Technitium zone kind. No installation identifier — a value in the same database as
     * a clone cannot distinguish a clone.
     */
    private ZoneIdentity ownershipIdentity(final DnsServer server, final DnsZone zone) {
        return new ZoneIdentity(server.getUuid(), zone.getAccountId(), zoneName(zone),
                zone.getType() == null ? "Public" : zone.getType().name(), "PRIMARY");
    }

    /** Every TXT value at the reserved name, read through the transport, not the record API. */
    private List<String> readMarkerValues(final DnsServer server, final String zoneName) throws Exception {
        final Map<String, String> params = new LinkedHashMap<>();
        params.put("zone", zoneName);
        params.put("domain", OwnershipMarker.recordName(zoneName));
        params.put("type", "TXT");
        final JsonNode r = call(server, "GET", "/api/zones/records/get", params);
        requireOk(r, "read ownership markers");
        final List<String> values = new ArrayList<>();
        final JsonNode records = r.path("response").path("records");
        if (records.isArray()) {
            for (final JsonNode rec : records) {
                final String v = valueOf(rec.path("rData"));
                if (v != null) {
                    values.add(v);
                }
            }
        }
        return values;
    }

    /** The single ownership decision for a zone, from CloudStack state plus what DNS answers. */
    private VerifyResult ownershipStatus(final DnsServer server, final DnsZone zone) throws Exception {
        return ZoneOwnership.evaluate(zone.getExternalReference(), readMarkerValues(server, zoneName(zone)),
                ownershipIdentity(server, zone));
    }

    /**
     * Refuse unless the zone verifiably belongs to this CloudStack row. An unreachable DNS server
     * refuses too: "we could not ask" is not "yes".
     */
    private void requireDestructiveOwnership(final DnsServer server, final DnsZone zone, final String op)
            throws DnsProviderException {
        final VerifyResult result;
        try {
            result = ownershipStatus(server, zone);
        } catch (final Exception e) {
            throw new DnsOperationException("technitium: cannot verify ownership before " + op
                    + " of zone '" + zoneName(zone) + "' (" + e.getClass().getSimpleName() + "); refusing");
        }
        if (!result.allowsDestructive()) {
            throw new DnsOperationException("technitium: refusing to " + op + " zone '" + zoneName(zone)
                    + "'. " + result.status().refusal() + " [" + result.composition() + "]");
        }
    }

    /**
     * D6 — remove a zone this invocation just created when the marker could not be installed or
     * proven. Without it the remote zone survives while CloudStack abandons its row, and the next
     * attempt hits the "remote zone already exists" refusal.
     *
     * <p>Attempted only when the create response proved this invocation created the exact requested
     * zone. A failed compensation is an ORPHAN: logged at ERROR, needs a human, not a retry loop.
     */
    private GlobalLock acquireOwnershipLock(final DnsZone zone, final String operation)
            throws DnsProviderException {
        if (zone == null || zone.getId() <= 0) {
            throw new DnsOperationException("technitium: cannot " + operation + " a zone without an internal id");
        }
        final GlobalLock lock = GlobalLock.getInternLock("technitium-zone-ownership-" + zone.getId());
        if (!lock.lock(60)) {
            lock.releaseRef();
            throw new DnsOperationException("technitium: another ownership operation is in progress for zone '"
                    + zoneName(zone) + "'");
        }
        return lock;
    }

    /** Add a marker for the given reference without removing any existing one (rotation step 5). */
    public void addOwnershipMarker(final DnsServer server, final DnsZone zone,
                                   final OwnershipReference reference) throws Exception {
        requirePrivateServer(server);
        writeOwnershipMarker(server, zone, reference);
    }

    /** Read back and cryptographically verify that a specific reference's marker is served. */
    public boolean verifyOwnershipMarker(final DnsServer server, final DnsZone zone,
                                         final OwnershipReference reference) throws Exception {
        requirePrivateServer(server);
        final String expected = ZoneOwnership.marker(reference, ownershipIdentity(server, zone)).encode();
        return readMarkerValues(server, zoneName(zone)).contains(expected);
    }

    /** Remove one exact TXT value at the reserved name — never a pattern, never a guess. */
    public void removeOwnershipMarkerValue(final DnsServer server, final DnsZone zone,
                                           final String value) throws Exception {
        requirePrivateServer(server);
        final String zoneName = zoneName(zone);
        final Map<String, String> params = new LinkedHashMap<>();
        params.put("zone", zoneName);
        params.put("domain", OwnershipMarker.recordName(zoneName));
        params.put("type", "TXT");
        params.put("text", value);
        final JsonNode r = call(server, "POST", "/api/zones/records/delete", params);
        if ("error".equals(r.path("status").asText())) {
            final String msg = sanitize(r.path("errorMessage").asText());
            if (!isAbsence(msg)) {
                throw new DnsOperationException("technitium: ownership marker removal failed: " + msg);
            }
        }
    }

    /**
     * Prove that the reserved ownership name is empty during a persisted-release retry.
     *
     * <p>This is deliberately separate from {@link #removeOwnershipMarkersForRelease}: a retry
     * must never infer authority from a markerless row or attempt a compensating DNS mutation.
     */
    public void verifyOwnershipMarkersAbsent(final DnsServer server, final DnsZone zone)
            throws Exception {
        requirePrivateServer(server);
        if (!readMarkerValues(server, zoneName(zone)).isEmpty()) {
            throw new DnsOperationException("technitium: ownership marker name is not empty for release retry");
        }
    }

    /**
     * Resume cleanup from an identity-bound pre-cleanup journal. An empty reserved name is
     * accepted only here, because the journal proves that this row previously held verified
     * ownership before the cleanup attempt. Any newly observed damaged or foreign-only set
     * refuses before a delete is issued.
     */
    public void removeOwnershipMarkersForRelease(final DnsServer server, final DnsZone zone,
                                                 final ReleasePendingReference journal)
            throws Exception {
        requirePrivateServer(server);
        if (journal == null || !journal.isPreCleanupJournal()
                || !journal.matches(ownershipIdentity(server, zone))
                || !journal.matchesPersistedReference(zone.getExternalReference())) {
            throw new DnsOperationException("technitium: release journal does not match the current zone identity");
        }
        final String name = zoneName(zone);
        final List<String> values = readMarkerValues(server, name);
        if (values.isEmpty()) {
            return;
        }
        final VerifyResult result = ZoneOwnership.evaluate(journal.ownershipReference().encode(), values,
                ownershipIdentity(server, zone));
        if (!result.allowsDestructive()) {
            throw new DnsOperationException("technitium: refusing resumed ownership marker release: "
                    + result.status().refusal());
        }
        for (final String value : new ArrayList<>(values)) {
            removeOwnershipMarkerValue(server, zone, value);
        }
        if (!readMarkerValues(server, name).isEmpty()) {
            throw new DnsOperationException("technitium: ownership marker name is not empty after release");
        }
    }

    /** Remove stale values during an explicit rotation or repair, retaining the current proof. */
    public int removeOtherOwnershipMarkerValues(final DnsServer server, final DnsZone zone,
                                                final OwnershipReference current) throws Exception {
        requirePrivateServer(server);
        final String expected = ZoneOwnership.marker(current, ownershipIdentity(server, zone)).encode();
        if (!readMarkerValues(server, zoneName(zone)).contains(expected)) {
            throw new DnsOperationException("technitium: current ownership marker is not present; refusing cleanup");
        }
        int removed = 0;
        for (String value : readMarkerValues(server, zoneName(zone))) {
            if (!expected.equals(value)) {
                removeOwnershipMarkerValue(server, zone, value);
                removed++;
            }
        }
        return removed;
    }

    /**
     * Read-only ownership inspection for {@link TechnitiumOwnershipManager}.
     *
     * <p>Deliberately narrow: a status plus evidence counters, never the key, the MAC or the
     * external reference. An unreachable server yields UNREACHABLE rather than throwing, so a
     * reconciliation pass can report it instead of aborting.
     */
    public VerifyResult inspectOwnership(final DnsServer server, final DnsZone zone) {
        if (isPublicServer(server)) {
            return VerifyResult.none(OwnershipStatus.UNREACHABLE);
        }
        try {
            return ownershipStatus(server, zone);
        } catch (final Exception e) {
            return VerifyResult.none(OwnershipStatus.UNREACHABLE);
        }
    }

    private void compensateProvision(final DnsServer server, final String name) {
        try {
            final Map<String, String> params = new LinkedHashMap<>();
            params.put("zone", name);
            final JsonNode r = call(server, "POST", "/api/zones/delete", params);
            if ("error".equals(r.path("status").asText())) {
                LOG.error("technitium: provision compensation failed");
            } else {
                LOG.warn("technitium: provision compensation completed");
            }
        } catch (Exception e) {
            LOG.error("technitium: provision compensation could not be completed");
        }
    }

    /**
     * Prove the marker just written is the marker the CONFIGURED ENDPOINT serves.
     *
     * <p>Scope is deliberately narrow. This reads back through the same API endpoint the marker was
     * written to, so it proves the write and the authority agree. It does <b>not</b> prove that the
     * secondary authoritative resolver has converged — the provider has no view of the secondaries
     * and no business failing a VM's DNS registration because replication is in flight.
     *
     * <p>Secondary convergence is verified where it belongs: the canary test queries both
     * authoritative servers after creation, migration, rotation and repair, and reconciliation
     * alarms on divergence. Making provisioning wait for it would couple VM creation to DNS
     * topology and contradict the rule that marker trouble never interrupts record registration.
     */
    private void verifyOwnershipRoundTrip(final DnsServer server, final DnsZone zone,
                                          final OwnershipReference reference) throws Exception {
        final String expected = ZoneOwnership.marker(reference, ownershipIdentity(server, zone)).encode();
        for (final String value : readMarkerValues(server, zoneName(zone))) {
            if (expected.equals(value)) {
                return;
            }
        }
        throw provisioningFailure(DNS_PROVISION_OWNERSHIP_FAILED);
    }

    private void requireNotReserved(final String zoneName, final String fqdn) throws DnsProviderException {
        if (OwnershipMarker.isReservedName(fqdn, zoneName)) {
            throw new DnsConflictException("technitium: '" + OwnershipMarker.RECORD_LABEL
                    + "' is reserved for zone ownership and is not writable through the record API");
        }
    }

    private JsonNode call(final DnsServer server, final String method, final String path,
                          final Map<String, String> params) throws Exception {
        String query = encodeParams(params);
        URL url = buildUrl(server, path, method.equals("POST") ? null : query);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        try {
            conn.setRequestMethod(method);
            conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(READ_TIMEOUT_MS);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("Authorization", "Bearer " + server.getDnsApiKey());
            conn.setRequestProperty("Accept", "application/json");
            // Trust must be applied before anything that connects — getOutputStream()
            // implicitly connects, so this cannot come after the POST body write.
            applyScopedTrust(conn, server);

            if ("POST".equals(method)) {
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
                byte[] body = query.getBytes(StandardCharsets.UTF_8);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(body);
                }
            }

            int code = conn.getResponseCode();
            if (code == 401 || code == 403) {
                // Deliberately does not echo the credential or the body.
                throw new DnsAuthenticationException("technitium: the API token was rejected");
            }
            if (code != 200) {
                throw new DnsOperationException("technitium: HTTP " + code);
            }
            return MAPPER.readTree(readBounded(conn.getInputStream()));
        } catch (final DnsProviderException e) {
            throw e;
        } catch (final IOException e) {
            // A peer that closes mid-response, or a read timeout, must surface as a provider
            // failure. Leaked raw, it bypasses every fail-closed branch that is supposed to refuse
            // before a mutation and reaches the manager as an unclassified runtime exception.
            // The cause is retained so isTransportFailure() still classifies it as transport.
            final DnsOperationException wrapped = new DnsOperationException(
                    "technitium: transport failure (" + e.getClass().getSimpleName() + ")");
            wrapped.initCause(e);
            throw wrapped;
        } finally {
            conn.disconnect();
        }
    }

    private static String encodeParams(final Map<String, String> params) throws Exception {
        if (params == null || params.isEmpty()) {
            return "";
        }
        StringBuilder q = new StringBuilder();
        for (Map.Entry<String, String> e : params.entrySet()) {
            if (q.length() > 0) {
                q.append('&');
            }
            q.append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8.name()))
             .append('=')
             .append(URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8.name()));
        }
        return q.toString();
    }

    private String readBounded(final InputStream in) throws Exception {
        if (in == null) {
            return "{}";
        }
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int total = 0;
        int n;
        while ((n = in.read(chunk)) > 0) {
            total += n;
            if (total > MAX_BODY_BYTES) {
                throw new DnsOperationException("technitium: response exceeded " + MAX_BODY_BYTES + " bytes");
            }
            buf.write(chunk, 0, n);
        }
        return new String(buf.toByteArray(), StandardCharsets.UTF_8);
    }

    private URL buildUrl(final DnsServer server, final String path, final String query) throws Exception {
        String base = server.getUrl();
        if (base == null || base.trim().isEmpty()) {
            throw new DnsOperationException("technitium: dns_server url is empty");
        }
        base = base.trim();

        boolean insecureAllowed = "true".equalsIgnoreCase(server.getDetail(DETAIL_ALLOW_INSECURE_HTTP));
        if (base.startsWith("http://")) {
            if (!insecureAllowed) {
                throw new DnsOperationException(
                        "technitium: refusing plaintext http; set detail " + DETAIL_ALLOW_INSECURE_HTTP + "=true explicitly");
            }
            LOG.warn("technitium: plaintext http explicitly allowed");
        } else if (!base.startsWith("https://")) {
            throw new DnsOperationException("technitium: dns_server url must start with https://");
        }

        URI uri = new URI(base);
        String host = uri.getHost();
        if (host == null) {
            throw new DnsOperationException("technitium: dns_server url has no host");
        }
        if (host.startsWith(MANAGEMENT_NETWORK_PREFIX)) {
            throw new DnsOperationException("technitium: refusing to contact the management network");
        }

        StringBuilder sb = new StringBuilder(uri.getScheme()).append("://").append(host);
        int port = uri.getPort();
        if (port <= 0 && server.getPort() != null && server.getPort() > 0) {
            port = server.getPort();
        }
        if (port > 0) {
            sb.append(':').append(port);
        }
        sb.append(path.startsWith("/") ? path : "/" + path);
        if (query != null && !query.isEmpty()) {
            sb.append('?').append(query);
        }
        return new URL(sb.toString());
    }

    private String hostOf(final DnsServer server) {
        try {
            URI uri = new URI(server.getUrl());
            int port = uri.getPort() > 0 ? uri.getPort() : (server.getPort() == null ? -1 : server.getPort());
            return port > 0 ? uri.getHost() + ":" + port : String.valueOf(uri.getHost());
        } catch (Exception e) {
            return "<unparseable url>";
        }
    }

    private static String normalise(final String name) {
        String n = name.trim().toLowerCase();
        return n.endsWith(".") ? n.substring(0, n.length() - 1) : n;
    }

    // ------------------------------------------------------------------ write-time guards

    /**
     * Qualify a caller-supplied name into an FQDN inside the zone.
     *
     * CloudStack passes record names RELATIVE to the zone ("ok", "_http._tcp"), while
     * Technitium's records API rejects anything that does not belong to the zone:
     *   "The domain name 'ok' does not belong to the zone: example.com"
     * Every earlier hand-made probe record used a full FQDN, which is why this was invisible
     * until the framework drove the provider.
     */
    private static String qualify(final String name, final String zoneName) {
        String n = normalise(name);
        String z = normalise(zoneName);
        if (n.equals(z) || n.endsWith("." + z)) {
            return n;
        }
        return n + "." + z;
    }

    /**
     * CONTAINMENT. A record must not be written into a parent or sibling zone.
     *
     * Relative names are qualified into this zone, so they are safe by construction. The only
     * thing worth refusing is an explicitly rooted name ("host.other.example.") that points
     * somewhere else — that is the shape a caller would use to reach out of the zone.
     */
    private static void requireWithinZone(final String rawName, final String zoneName) {
        if (rawName == null || !rawName.trim().endsWith(".")) {
            return; // relative — qualifying it keeps it inside this zone
        }
        String n = normalise(rawName);
        String z = normalise(zoneName);
        if (n.equals(z) || n.endsWith("." + z)) {
            return;
        }
        throw new IllegalArgumentException("technitium: record '" + rawName
                + "' is absolute and is not inside zone '" + zoneName + "'");
    }

    /**
     * Per-zone configuration, read ONLY from an operator-controlled dns_server detail:
     * {@code zone.<canonicalZoneName>.<key>}, e.g. {@code zone.vpc-...example.internal.allow}.
     *
     * <h2>Why the zone DESCRIPTION is no longer consulted (F1)</h2>
     *
     * <p>An earlier revision read {@code allow=} / {@code max_ttl=} from {@code zone.getDescription()}
     * because that field is the only one an operator could change after the fact. That reasoning was
     * backwards: {@code updateDnsZone} is reachable by the zone's own account, so the "control" was
     * written in a field the tenant controls. A zone owner could widen its own permitted CIDRs, or
     * raise its own TTL cap, with a single API call.
     *
     * <p>The description is now ignored for security decisions. If it still contains these keys it
     * is reported, so the operator knows to remove them, but it never changes behaviour. The detail
     * rows are administrator-supplied and were migrated from the descriptions before this change.
     *
     * <p>Returns null when unset, which every caller treats as "no opinion", never as a default.
     */
    private static String zoneSetting(final DnsServer server, final DnsZone zone, final String key) {
        if (zone == null) {
            return null;
        }
        // KEYED BY ZONE UUID, NOT NAME.
        // A name-keyed detail is inherited by any later zone created with the same name, possibly
        // in a different account: configuration written for one tenant would silently apply to
        // another. UUID is fresh on every recreation, so inheritance is structurally impossible
        // rather than procedurally avoided.
        final String zoneKey = zone.getUuid() == null ? "" : zone.getUuid();

        // F1: the description is NOT a configuration source. It is tenant-writable via
        // updateDnsZone, so honouring security settings from it let a zone owner widen its own
        // permitted CIDRs. Report it, never obey it.
        final String desc = zone.getDescription();
        if (desc != null && (desc.toLowerCase().contains("allow=") || desc.toLowerCase().contains("max_ttl="))) {
            LOG.warn("technitium: zone {} description contains security keys that are NO LONGER honoured; "
                    + "set them as dns_server details 'zone.<uuid>.<key>' instead", zone.getName());
        }
        if (server == null || zoneKey.isEmpty()) {
            return null;
        }
        try {
            final String detailKey = "zone." + zoneKey + "." + key;
            final String v = server.getDetail(detailKey);
            return v == null || v.trim().isEmpty() ? null : v.trim();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * TTL CLAMP. {@code max_ttl=N} caps the TTL a zone may serve. A record naming a VM
     * address that can change on restart should not be cached for an hour, and the provider —
     * not the caller — is the last place that can enforce it.
     */
    private static int clampTtl(final DnsServer server, final DnsZone zone, final int requested) {
        int ttl = requested > 0 ? requested : DEFAULT_TTL;
        String max = zoneSetting(server, zone, "max_ttl");
        if (max == null) {
            return ttl;
        }
        try {
            int cap = Integer.parseInt(max);
            if (cap > 0 && ttl > cap) {
                return cap;
            }
        } catch (NumberFormatException ignored) {
            // a malformed cap must not block writes; leave the TTL alone
        }
        return ttl;
    }

    /**
     * PREFIX ALLOW-LIST. {@code allow=} is a comma-separated CIDR list; any A/AAAA value
     * outside it is refused. Unset means no restriction.
     *
     * This exists because the plugin cannot work out a network's subnet by itself —
     * DnsZone.getAssociatedNetworks() returns ids, not CIDRs — so the permitted address space
     * has to be supplied. It is the one control that keeps a multi-NIC VM's storage address out
     * of a tier zone, and keeps two VPCs with identical RFC1918 space out of each other's names.
     */
    private static void requireAllowedAddress(final DnsServer server, final DnsZone zone,
                                              final String type, final String value) {
        if (!"A".equals(type) && !"AAAA".equals(type)) {
            return;
        }
        final String allow = zoneSetting(server, zone, "allow");
        if (allow == null) {
            // FAIL CLOSED FOR RESTRICTED ZONES.
            // Opt-in semantics ("no entry = no restriction") are safe only while entries never
            // vanish. Any identity-bound store can produce an absent entry — a recreated zone, a
            // missed migration — and under opt-in that silently WIDENS permission. A zone that
            // declares itself restricted must therefore refuse rather than permit.
            if ("restricted".equalsIgnoreCase(zoneSetting(server, zone, "mode"))) {
                throw new IllegalArgumentException("technitium: zone is declared restricted but carries "
                        + "no allow-list; refusing to publish " + value + ". Set zone.<uuid>.allow.");
            }
            return;
        }
        if (!addressInAny(value, allow)) {
            throw new IllegalArgumentException("technitium: address " + value + " is outside the "
                    + "address space this zone may publish (" + allow + ")");
        }
    }

    // ------------------------------------------------------------------ RIB proof (F3)

    /**
     * True when this zone must prove that every published address is routed.
     *
     * <p>Required for Isolated associations via {@code zone.<zone-uuid>.rib=required}. Absence means "this
     * zone is not a BGP tier" and no proof is attempted — which is why the manager refuses a
     * {@code nic-ip} publication into a zone that does not carry the setting. A value other than
     * {@code required} is a refusal, not an "off": a typo must never silently disable the control.
     */
    private static boolean requiresRib(final DnsServer server, final DnsZone zone) throws DnsProviderException {
        final String v = zoneSetting(server, zone, ZONE_SETTING_RIB);
        if (v == null) {
            return false;
        }
        if ("required".equalsIgnoreCase(v)) {
            return true;
        }
        throw new DnsOperationException("technitium: zone " + zoneName(zone) + " sets '" + ZONE_SETTING_RIB
                + "=" + sanitize(v) + "'; the only understood value is 'required'");
    }

    private static boolean isAddressType(final String type) {
        return "A".equals(type) || "AAAA".equals(type);
    }

    /**
     * Fetch and parse the RIB snapshot.
     *
     * <p><b>Fails closed.</b> Every abnormal condition throws: unset URL, unreachable oracle,
     * non-200, unparseable body, missing or stale {@code generatedAt}, a snapshot with no
     * BGP-learned prefix, a malformed {@code bgp_rib_max_age}. There is deliberately no cached
     * "last known good" snapshot: a withdrawn prefix would keep being proved by it, which is the
     * silent-uselessness failure this control exists to remove.
     *
     * <p>Response contract (RFC3339 UTC, no body text is ever echoed into an exception):
     * <pre>
     * { "generatedAt": "<UTC timestamp>",
     *   "prefixes": [ { "prefix": "203.0.113.0/24", "protocol": "bgp" }, ... ] }
     * </pre>
     */
    private Rib fetchRib(final DnsServer server) throws DnsProviderException {
        final String rawUrl = server == null ? null : server.getDetail(DETAIL_BGP_RIB_URL);
        if (rawUrl == null || rawUrl.trim().isEmpty()) {
            throw new DnsOperationException("technitium: this zone requires RIB proof but dns_server has no '"
                    + DETAIL_BGP_RIB_URL + "'");
        }
        final URL url;
        try {
            url = new URL(rawUrl.trim());
        } catch (Exception e) {
            throw new DnsOperationException("technitium: '" + DETAIL_BGP_RIB_URL + "' is not a URL");
        }
        final boolean insecureAllowed = "true".equalsIgnoreCase(server.getDetail(DETAIL_ALLOW_INSECURE_HTTP));
        final String scheme = url.getProtocol() == null ? "" : url.getProtocol().toLowerCase();
        if (!"https".equals(scheme) && !("http".equals(scheme) && insecureAllowed)) {
            throw new DnsOperationException("technitium: '" + DETAIL_BGP_RIB_URL + "' must be https; plaintext"
                    + " requires " + DETAIL_ALLOW_INSECURE_HTTP + "=true");
        }
        if ("http".equals(scheme)) {
            LOG.warn("technitium: PLAINTEXT http RIB oracle in use for {}", url.getHost());
        }
        final String host = url.getHost();
        if (host == null || !detailCsvContains(server.getDetail(DETAIL_BGP_RIB_ALLOWED_HOSTS), host)) {
            throw new DnsOperationException("technitium: RIB oracle host is not in '"
                    + DETAIL_BGP_RIB_ALLOWED_HOSTS + "'");
        }
        if (url.getUserInfo() != null || url.getRef() != null) {
            throw new DnsOperationException("technitium: RIB oracle URL must not contain user-info or a fragment");
        }
        try {
            for (InetAddress address : InetAddress.getAllByName(host)) {
                final String literal = address.getHostAddress();
                if (address.isAnyLocalAddress() || address.isLoopbackAddress()
                        || address.isLinkLocalAddress() || address.isMulticastAddress()
                        || literal.startsWith(MANAGEMENT_NETWORK_PREFIX)) {
                    throw new DnsOperationException("technitium: RIB oracle resolves to a prohibited address");
                }
            }
        } catch (DnsProviderException e) {
            throw e;
        } catch (Exception e) {
            throw new DnsOperationException("technitium: RIB oracle host could not be resolved safely");
        }

        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(RIB_CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(RIB_READ_TIMEOUT_MS);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("Accept", "application/json");
            applyScopedTrust(conn, server);
            final int code = conn.getResponseCode();
            if (code != 200) {
                throw new DnsOperationException("technitium: RIB oracle answered HTTP " + code);
            }
            return parseRib(MAPPER.readTree(readBounded(conn.getInputStream())), server);
        } catch (DnsProviderException e) {
            throw e;
        } catch (Exception e) {
            // Never interpolate upstream text or the URL: either could carry anything.
            throw new DnsOperationException("technitium: RIB oracle unreachable ("
                    + e.getClass().getSimpleName() + ")");
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static Rib parseRib(final JsonNode root, final DnsServer server) throws DnsProviderException {
        final String generated = root.path("generatedAt").asText("");
        if (generated.trim().isEmpty()) {
            throw new DnsOperationException("technitium: RIB snapshot has no 'generatedAt';"
                    + " its freshness cannot be proved");
        }
        final long generatedMs;
        try {
            generatedMs = java.time.Instant.parse(generated.trim()).toEpochMilli();
        } catch (Exception e) {
            throw new DnsOperationException("technitium: RIB 'generatedAt' is not an RFC3339 UTC instant");
        }
        final long ageMs = System.currentTimeMillis() - generatedMs;
        final int maxAge = positiveIntDetail(server, DETAIL_BGP_RIB_MAX_AGE, DEFAULT_RIB_MAX_AGE_SECONDS);
        if (ageMs > maxAge * 1000L) {
            throw new DnsOperationException("technitium: RIB snapshot is " + (ageMs / 1000L)
                    + "s old; the limit is " + maxAge + "s");
        }
        if (ageMs < -RIB_MAX_SKEW_MS) {
            throw new DnsOperationException("technitium: RIB snapshot is dated in the future");
        }
        final JsonNode arr = root.path("prefixes");
        if (!arr.isArray() || arr.size() == 0) {
            throw new DnsOperationException("technitium: RIB snapshot carries no prefixes");
        }
        final List<Prefix> learned = new ArrayList<>();
        for (JsonNode n : arr) {
            // A connected or static route says the router can reach the prefix, not that it
            // ADVERTISES it. Only a BGP-learned entry proves what a consumer will see.
            if (!"bgp".equalsIgnoreCase(n.path("protocol").asText(""))) {
                continue;
            }
            Prefix p = Prefix.parse(n.path("prefix").asText(""));
            if (p != null) {
                learned.add(p);
            }
        }
        if (learned.isEmpty()) {
            throw new DnsOperationException("technitium: RIB snapshot contains no BGP-learned prefixes");
        }
        return new Rib(generated.trim(), learned);
    }

    private static boolean detailCsvContains(final String csv, final String expected) {
        if (csv == null || expected == null) {
            return false;
        }
        for (String value : csv.split(",")) {
            if (expected.trim().equalsIgnoreCase(value.trim())) {
                return true;
            }
        }
        return false;
    }

    /** A present-but-malformed numeric detail is a refusal: defaulting would relax the control. */
    private static int positiveIntDetail(final DnsServer server, final String key, final int fallback)
            throws DnsProviderException {
        final String v = server == null ? null : server.getDetail(key);
        if (v == null || v.trim().isEmpty()) {
            return fallback;
        }
        try {
            final int n = Integer.parseInt(v.trim());
            if (n > 0) {
                return n;
            }
        } catch (NumberFormatException ignored) {
            // falls through to the refusal below
        }
        throw new DnsOperationException("technitium: dns_server detail '" + key + "' is not a positive integer");
    }

    /**
     * PREFIX PROOF. Each value must be covered by a prefix the RIB reports as
     * BGP-learned. Longest match wins only for the log line; any covering match is sufficient.
     */
    private static void requireAdvertised(final Rib rib, final String type, final List<String> values,
                                          final String zoneName, final String allowedCidrs)
            throws DnsProviderException {
        if (allowedCidrs == null || allowedCidrs.trim().isEmpty()) {
            throw new DnsOperationException("technitium: RIB proof requires an explicit zone allow-list");
        }
        final List<Prefix> allowed = new ArrayList<>();
        for (String cidr : allowedCidrs.split(",")) {
            final Prefix parsed = Prefix.parse(cidr);
            if (parsed == null) {
                throw new DnsOperationException("technitium: zone allow-list contains an invalid CIDR");
            }
            allowed.add(parsed);
        }
        for (String value : values) {
            if (!looksLikeAddressLiteral(value)) {
                throw new IllegalArgumentException("technitium: '" + sanitize(value) + "' is not an address literal");
            }
            if (!familyMatches(type, value)) {
                throw new IllegalArgumentException("technitium: " + type + " record carries " + value);
            }
            final byte[] addr;
            try {
                addr = InetAddress.getByName(value).getAddress();
            } catch (Exception e) {
                throw new IllegalArgumentException("technitium: '" + sanitize(value) + "' is not a valid address");
            }
            Prefix allowedPrefix = null;
            for (Prefix p : allowed) {
                if (p.net.length == addr.length && p.bits <= addr.length * 8
                        && samePrefix(p.net, addr, p.bits)
                        && (allowedPrefix == null || p.bits > allowedPrefix.bits)) {
                    allowedPrefix = p;
                }
            }
            if (allowedPrefix == null) {
                throw new DnsOperationException("technitium: refusing to publish " + value
                        + ": it is outside the administrator allow-list");
            }

            Prefix best = null;
            for (Prefix p : rib.prefixes) {
                if (p.net.length != addr.length || p.bits > addr.length * 8) {
                    continue;
                }
                // A default route or aggregate broader than the tenant CIDR does not prove that
                // the tenant prefix itself is advertised.
                if (p.bits < allowedPrefix.bits) {
                    continue;
                }
                if (samePrefix(p.net, addr, p.bits) && (best == null || p.bits > best.bits)) {
                    best = p;
                }
            }
            if (best == null) {
                throw new DnsOperationException("technitium: refusing to publish " + value + " in zone "
                        + zoneName + ": no BGP-learned prefix in the RIB covers it");
            }
            LOG.info("technitium: rib proof {} {} covered by {} (snapshot {})",
                    zoneName, value, best.text, rib.generatedAt);
        }
    }

    /** A CIDR from the RIB, held as bytes so that proving it can never trigger name resolution. */
    private static final class Prefix {
        final byte[] net;
        final int bits;
        final String text;

        private Prefix(final byte[] net, final int bits, final String text) {
            this.net = net;
            this.bits = bits;
            this.text = text;
        }

        static Prefix parse(final String cidr) {
            if (cidr == null) {
                return null;
            }
            final String s = cidr.trim();
            final int slash = s.indexOf('/');
            if (slash <= 0) {
                return null;
            }
            try {
                final int bits = Integer.parseInt(s.substring(slash + 1).trim());
                final String net = s.substring(0, slash).trim();
                if (!looksLikeAddressLiteral(net)) {
                    return null;
                }
                final byte[] bytes = InetAddress.getByName(net).getAddress();
                if (bits < 0 || bits > bytes.length * 8) {
                    return null;
                }
                return new Prefix(bytes, bits, net + "/" + bits);
            } catch (Exception e) {
                return null;
            }
        }
    }

    private static final class Rib {
        final String generatedAt;
        final List<Prefix> prefixes;

        Rib(final String generatedAt, final List<Prefix> prefixes) {
            this.generatedAt = generatedAt;
            this.prefixes = prefixes;
        }
    }

    /**
     * True when a delete failure actually means "there was nothing to delete".
     *
     * These must never surface as exceptions. CloudStack calls deleteRecord for the address
     * family a VM does NOT have on every registration, and it answers any provider exception by
     * rolling back the transaction that records the NIC's DNS name — while anything we already
     * wrote stays in DNS, orphaned and uncollectable (observed in live testing).
     */
    private static boolean isAbsence(final String msg) {
        if (msg == null) {
            return false;
        }
        String m = msg.toLowerCase();
        return m.contains("no such record")
                || m.contains("not found")
                || m.contains("does not exist")
                || m.contains("invalid ip address family")
                || m.contains("does not belong to the zone");
    }

    /**
     * Best-effort undo of values already written by the same addRecord call. The provider cannot
     * make CloudStack's transaction atomic, but it can avoid leaving its own partial writes behind
     * when it has to fail.
     */
    private void removeValuesQuietly(final DnsServer server, final String zoneName, final String fqdn,
                                     final String type, final List<String> values) {
        for (String v : values) {
            Map<String, String> p = new LinkedHashMap<>();
            p.put("zone", zoneName);
            p.put("domain", fqdn);
            p.put("type", type);
            try {
                putValue(p, type, v);
                call(server, "POST", "/api/zones/records/delete", p);
                LOG.info("technitium: compensated — removed {} {} {} after a failed add", type, fqdn, v);
            } catch (Exception e) {
                LOG.warn("technitium: compensation failed for {} {} {}: {}", type, fqdn, v,
                        e.getClass().getSimpleName());
            }
        }
    }

    /** True when the address family of {@code value} matches the record type (A vs AAAA). */
    private static boolean familyMatches(final String type, final String value) {
        boolean v6 = value != null && value.indexOf(':') >= 0;
        if ("A".equals(type)) {
            return !v6;
        }
        if ("AAAA".equals(type)) {
            return v6;
        }
        return true;
    }

    /** True when {@code address} falls inside any CIDR in the comma-separated list. */
    private static boolean addressInAny(final String address, final String cidrList) {
        if (address == null || !looksLikeAddressLiteral(address)) {
            return false;
        }
        InetAddress addr;
        try {
            addr = InetAddress.getByName(address);
        } catch (Exception e) {
            return false;
        }
        for (String raw : cidrList.split(",")) {
            String cidr = raw.trim();
            if (cidr.isEmpty()) {
                continue;
            }
            String net = cidr;
            int bits = -1;
            int slash = cidr.indexOf('/');
            if (slash > 0) {
                net = cidr.substring(0, slash).trim();
                try {
                    bits = Integer.parseInt(cidr.substring(slash + 1).trim());
                } catch (NumberFormatException e) {
                    continue;
                }
            }
            if (!looksLikeAddressLiteral(net)) {
                continue;
            }
            try {
                InetAddress base = InetAddress.getByName(net);
                byte[] a = addr.getAddress();
                byte[] b = base.getAddress();
                if (a.length != b.length) {
                    continue;
                }
                int maxBits = a.length * 8;
                int use = bits < 0 ? maxBits : Math.min(bits, maxBits);
                if (samePrefix(a, b, use)) {
                    return true;
                }
            } catch (Exception ignored) {
                // a malformed entry is skipped, not fatal
            }
        }
        return false;
    }

    private static boolean samePrefix(final byte[] a, final byte[] b, final int bits) {
        int full = bits / 8;
        int rem = bits % 8;
        for (int i = 0; i < full; i++) {
            if (a[i] != b[i]) {
                return false;
            }
        }
        if (rem > 0) {
            int mask = 0xFF << (8 - rem);
            if ((a[full] & mask) != (b[full] & mask)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Reject anything that is not an address literal BEFORE it reaches InetAddress, whose
     * getByName() would happily perform a DNS lookup for a hostname and turn a record write into
     * an outbound query.
     */
    private static boolean looksLikeAddressLiteral(final String v) {
        if (v == null || v.isEmpty()) {
            return false;
        }
        return v.matches("[0-9.]+") || (v.indexOf(':') > 0 && v.matches("[0-9a-fA-F:.]+"));
    }

    /** Never let an upstream message carry more than a short, single-line summary. */
    private static String sanitize(final String message) {
        if (message == null) {
            return "";
        }
        String m = message.replaceAll("[\\r\\n]+", " ").trim();
        return m.length() > 200 ? m.substring(0, 200) + "..." : m;
    }

    // ------------------------------------------------------------------ scoped TLS trust

    /**
     * TLS trust for THIS plugin's connections only.
     *
     * Why not import the internal root into the JVM cacerts:
     *   - cacerts is shared by every TLS client in the management server, so one plugin's
     *     need would widen trust for all of them;
     *   - a Java package upgrade can replace cacerts and silently drop the import;
     *   - {@code -Djavax.net.ssl.trustStore} REPLACES the default store rather than adding
     *     to it, which breaks public TLS in the same JVM.
     *
     * Instead the CA bundle is read from the host's OS trust store (which the estate already
     * distributes to every guest) and installed on this connection only. Hostname
     * verification is untouched — HttpsURLConnection applies the default verifier.
     *
     * The bundle path is overridable per server row with the {@code ca_bundle_path} detail.
     */
    private static final String DEFAULT_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt";
    private static final Map<String, SSLContext> TRUST_CACHE = new ConcurrentHashMap<>();

    private void applyScopedTrust(final HttpURLConnection conn, final DnsServer server) {
        if (!(conn instanceof HttpsURLConnection)) {
            return;
        }
        String bundle = server.getDetail("ca_bundle_path");
        if (bundle == null || bundle.trim().isEmpty()) {
            bundle = DEFAULT_CA_BUNDLE;
        }
        try {
            SSLContext ctx = TRUST_CACHE.get(bundle);
            if (ctx == null) {
                ctx = buildScopedContext(bundle);
                if (ctx != null) {
                    TRUST_CACHE.put(bundle, ctx);
                }
            }
            if (ctx != null) {
                ((HttpsURLConnection) conn).setSSLSocketFactory(ctx.getSocketFactory());
            }
        } catch (Exception e) {
            // Fall back to the JVM default store rather than failing the call here; a
            // certificate that cannot be validated will still be rejected by the handshake.
            LOG.warn("technitium: could not build scoped trust from {}: {}", bundle, e.getClass().getSimpleName());
        }
    }

    private SSLContext buildScopedContext(final String bundlePath) throws Exception {
        File f = new File(bundlePath);
        if (!f.isFile()) {
            LOG.warn("technitium: CA bundle {} not found — using the JVM default trust store", bundlePath);
            return null;
        }
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        ks.load(null, null);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        int added = 0;
        try (InputStream in = new FileInputStream(f)) {
            for (Certificate c : cf.generateCertificates(in)) {
                ks.setCertificateEntry("ca-" + added, c);
                added++;
            }
        }
        if (added == 0) {
            LOG.warn("technitium: CA bundle {} contained no certificates", bundlePath);
            return null;
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        X509TrustManager custom = firstX509(tmf.getTrustManagers());

        TrustManagerFactory dflt = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        dflt.init((KeyStore) null);
        X509TrustManager jvmDefault = firstX509(dflt.getTrustManagers());

        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[] {new CompositeTrustManager(custom, jvmDefault)}, new SecureRandom());
        LOG.info("technitium: scoped trust established from {} ({} CA certificate(s))", bundlePath, added);
        return ctx;
    }

    private static X509TrustManager firstX509(final TrustManager[] managers) {
        if (managers != null) {
            for (TrustManager tm : managers) {
                if (tm instanceof X509TrustManager) {
                    return (X509TrustManager) tm;
                }
            }
        }
        return null;
    }

    /**
     * Tries the internal CA first, then the JVM default store — so an internal certificate
     * validates without weakening or replacing anything the JVM already trusts.
     * checkClientTrusted is delegated, never empty.
     */
    private static final class CompositeTrustManager implements X509TrustManager {
        private final X509TrustManager primary;
        private final X509TrustManager fallback;

        CompositeTrustManager(final X509TrustManager primary, final X509TrustManager fallback) {
            this.primary = primary;
            this.fallback = fallback;
        }

        @Override
        public void checkServerTrusted(final X509Certificate[] chain, final String authType) throws CertificateException {
            if (primary != null) {
                try {
                    primary.checkServerTrusted(chain, authType);
                    return;
                } catch (CertificateException ignored) {
                    // fall through to the JVM default
                }
            }
            if (fallback == null) {
                throw new CertificateException("no trust anchor available for " + authType);
            }
            fallback.checkServerTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(final X509Certificate[] chain, final String authType) throws CertificateException {
            if (fallback != null) {
                fallback.checkClientTrusted(chain, authType);
            } else if (primary != null) {
                primary.checkClientTrusted(chain, authType);
            } else {
                throw new CertificateException("no trust anchor available for " + authType);
            }
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            java.util.List<X509Certificate> all = new java.util.ArrayList<>();
            if (primary != null && primary.getAcceptedIssuers() != null) {
                all.addAll(java.util.Arrays.asList(primary.getAcceptedIssuers()));
            }
            if (fallback != null && fallback.getAcceptedIssuers() != null) {
                all.addAll(java.util.Arrays.asList(fallback.getAcceptedIssuers()));
            }
            return all.toArray(new X509Certificate[0]);
        }
    }
}
