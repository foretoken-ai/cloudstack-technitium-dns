#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns
# Static release gates for cross-file hardening properties. Behavioral integration tests remain
# required against a fake Technitium server and an exact CloudStack 4.23 classpath.
set -euo pipefail
cd "$(dirname "$0")"
P='technitium-plugin/src/overlay/org/apache/cloudstack/dns/technitium/TechnitiumProvider.java'
M='technitium-plugin/src/overlay/org/apache/cloudstack/dns/technitium/TechnitiumOwnershipManager.java'
C='technitium-plugin/src/overlay/org/apache/cloudstack/dns/technitium/GetTechnitiumZoneOwnershipCmd.java'
D='cloudstack-patches/src/org/apache/cloudstack/dns/DnsProviderManagerImpl.java'
U='cloudstack-patches/src/org/apache/cloudstack/api/command/user/dns/UpdateDnsServerCmd.java'
S='cloudstack-patches/install/apply-package-patches.sh'
fail=0
ok() { echo "  ok   $*"; }
need() { if grep -qE "$1" "$2"; then ok "$3"; else echo "  FAIL $3"; fail=1; fi; }
none() { if grep -qE "$1" "$2"; then echo "  FAIL $3"; fail=1; else ok "$3"; fi; }

need 'accountManager\.checkAccess' "$M" 'status path enforces CloudStack account access'
need 'DnsProviderType\.Technitium' "$M" 'ownership APIs reject non-Technitium zones'
need 'server\.getPublicServer\(\)' "$M" 'ownership APIs reject public Technitium rows'
need '@ACL\(accessType = SecurityChecker\.AccessType\.UseEntry\)' "$C" 'status command carries an ACL annotation'
need 'RepairTechnitiumZoneOwnershipCmd\.class' "$M" 'root-only marker repair API is registered'
none 'ScanTechnitiumZoneRowsCmd\.class' "$M" 'row-deleting sweep API is not registered'
none 'dnsZoneDao\.remove' "$M" 'ownership manager never bypasses native zone cleanup'
need 'OwnershipReleaseSequence\.release' "$M" 'release uses the selected ownership release sequence'
need 'removeOwnershipMarkersForRelease' "$M" 'owned release removes and verifies exact marker values'
need 'OwnershipReleaseSequence\.retryPending' "$M" 'pending release retries only through the pending sequence'
need 'ReleasePendingReference\.createJournal' "$M" 'owned release persists the pre-cleanup identity-bound journal'
need 'asPostCleanupPending' "$M" 'owned release persists the post-cleanup pending state'
need 'ReleasePendingReference\.parse' "$M" 'pending release parses the persisted release state'
need 'OwnershipReleaseSequence\.resumeJournal' "$M" 'journal release retries only through the journal sequence'
need 'persistCompletionState' 'technitium-plugin/src/pure/org/apache/cloudstack/dns/technitium/OwnershipReleaseSequence.java' 'release sequence persists before native unmanage'
need 'verifyOwnershipMarkersAbsent' "$P" 'pending release proves marker absence before unmanage'
need 'dnsZoneDao\.update' "$M" 'release completion state is persisted through the DNS-zone DAO'
need 'OwnershipStatus\.IMPORTED' "$M" 'imported release uses the row-only status'
none 'technitiumProvider\.deleteZone|provider\.deleteZone' "$M" 'ownership release never calls provider zone deletion'
need 'dnsProviderManager\.deleteDnsZone\(zoneId, true\)' "$M" 'release uses native unmanage cleanup'
need 'if \(!dnsZoneDao\.update\(zoneId, zone\)\)' "$M" 'rotation refuses a failed DB key switch'
need 'dnsZoneDao\.findById\(zoneId\)' "$M" 'rotation reloads persisted state'
need 'lock\.releaseRef\(\)' "$M" 'distributed lock references are released'
need 'acquireOwnershipLock' "$P" 'provider update/delete share the ownership lock'
need 'remoteZoneExists' "$P" 'zone provisioning uses raw existence only and never marker adoption'
need 'create response did not identify the requested zone' "$P" 'zone creation verifies the provider response identity'
need 'AllowOnlyZoneNameServers' "$P" 'zone transfer is restricted to authoritative nameservers'
need 'already exists with a different value' "$P" 'record collisions compare values and refuse overwrite'
need 'bgp_rib_allowed_hosts' "$P" 'RIB oracle requires a host allowlist'
need 'requireRoutedGateway' "$D" 'Isolated association probes the tier gateway when no RIB oracle is configured'
need 'firstHostOf' "$D" 'the probed gateway is derived from the network CIDR, not guessed'
need 'ProcessBuilder' "$D" 'the routing probe is ICMP via ping; the JVM cannot open a raw socket unprivileged'
need 'MESSAGE_ASSIGN_NIC_SECONDARY_IP_EVENT' "$D" 'secondary-IP assigns are subscribed on the message bus, not inferred from NIC events'
need 'DETAIL_SECONDARY_IPS' "$D" 'secondary-IP publication is opt-in per server'
need 'isDynamicRoutedNetwork' "$D" 'the BGP peer precondition applies only to dynamically routed networks'
need 'getBgpPeersForVpc' "$D" 'association refuses a dynamically routed network with no BGP peer'
need 'VM_POWER_STATE' "$D" 'out-of-band power changes are subscribed, not only deploy and destroy'
need 'entityManager.findById' "$D" 'power state is read through the entity service, not a DAO'
none 'requires .*rib=required, bgp_rib_url, and bgp_rib_allowed_hosts' "$D" 'RIB oracle is not a mandatory precondition for Isolated association'
need 'p\.bits < allowedPrefix\.bits' "$P" 'RIB default/broad routes cannot prove a narrower tenant prefix'
need 'TechnitiumProvisioningProfile\.DETAIL_MODE' "$P" 'provider reads the namespaced provisioning profile'
need 'requirePrivateServer\(server\)' "$P" 'provider provisioning refuses public server rows before remote actions'
need 'verifyCatalogPreflight' "$P" 'catalog provisioning proves configured catalog type before create'
need '"Catalog"\.equals' "$P" 'catalog provisioning requires the exact Catalog type'
need 'verifyCatalogMembership' "$P" 'catalog provisioning reads membership back'
need 'authoritativeDnsVerifier\.verify' "$P" 'catalog provisioning proves every configured authority'
none 'catalog_zone' "$P" 'legacy catalog detail alias is removed'
none '\\bSELECT\\b|\\bUPDATE[[:space:]]+dns_|\\bmysql\\b' "$P" 'provider contains no raw SQL'
need 'prefix \+ "networks"' "$D" 'isolated association requires an explicit network UUID allowlist'
need 'mode=restricted' "$D" 'isolated association requires restricted mode'
need 'DnsProviderType\.Technitium\.equals\(dnsServer\.getProviderType\(\)\)' "$D" 'Technitium manager updates reject public server rows'
need '@Parameter\(name = ApiConstants\.DETAILS' "$U" 'patch 6 declares the updateDnsServer details parameter'
need 'enforceRootAdminOnly\(caller.getId\(\)\)' "$D" 'details path requires root admin in the manager'
need 'accountMgr\.checkAccess\(caller, null, true, dnsServer\)' "$D" 'details path retains normal DNS-server entity access'
need 'dnsServerDao\.saveDetails\(dnsServer\)' "$D" 'details path persists through the DAO after row update'
need 'merged\.values\(\)\.removeIf\(v -> v == null \|\| v\.isEmpty\(\)\)' "$D" 'empty or null submitted detail values clear the key'
need 'dnsServerDao\.findById\(dnsServerId\)' "$D" 'details path reloads the row for exact persistence proof'
need 'cmdList\.add\(UpdateDnsServerCmd\.class\)' "$D" 'manager registers the patch-6 update command'
none 'response\.setDetails|response\.setDnsApiKey' "$D" 'DNS-server responses do not disclose details or credentials'
none '\bSELECT\b|\bUPDATE[[:space:]]+dns_|\bmysql\b' "$S" 'package installer performs no direct SQL'

if [ "$fail" -ne 0 ]; then
  echo 'RESULT: HARDENING CHECKS FAILED'
  exit 1
fi
echo 'RESULT: HARDENING CHECKS PASSED'
