#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns

"""Catalog-zone operations for the CloudStack DNS pair (RFC 9432).

Why this exists
---------------
A Technitium Secondary transfers the zones it already holds. NOTIFY updates a known zone and
never creates one, so a zone created through CloudStack is invisible to the peer until something
adds it there. CloudStack's provider is given exactly one endpoint and must not be handed
credentials for a second one, so the join has to be driven from the DNS side.

A catalog zone solves it without a second token anywhere: the primary publishes the list of member
zones, each peer's SecondaryCatalog transfers that list and provisions/removes its own copies.
The provider's part is a single `catalog=` parameter on zones/create, driven by the
`technitium.catalog.zone` detail on the DNS server.

What this tool is NOT
---------------------
It is not a reconciler that adopts whatever it finds. `apply` only touches zones named explicitly
on the command line, because "everything with a plausible marker" is exactly the enumeration that
turns a convenience into an authority. `status` and `plan` are read-only.

Credentials: TECHNITIUM_URL / TECHNITIUM_USER / TECHNITIUM_PASSWORD for the primary and
TECHNITIUM_<SLUG>_URL / _PASSWORD for each peer, from the environment or
~/.config/cloudstack-technitium/technitium.env. Nothing is printed.
"""

import argparse
import json
import os
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request

CENTRAL = os.path.expanduser("~/.config/cloudstack-technitium/technitium.env")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def read_env(path):
    out = {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
    except FileNotFoundError:
        pass
    return out


ENV = read_env(CENTRAL)


def setting(name):
    return os.environ.get(name) or ENV.get(name)


def login(base, password):
    body = urllib.parse.urlencode({"user": "admin", "pass": password}).encode()
    req = urllib.request.Request(
        base.rstrip("/") + "/api/user/login", data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=10, context=CTX) as r:
        payload = json.loads(r.read())
    if payload.get("status") != "ok":
        raise SystemExit(f"login refused at {urllib.parse.urlparse(base).hostname}")
    return payload["token"]


class Server:
    def __init__(self, role, base, password):
        self.role = role
        self.base = base
        self.token = login(base, password)
        self.host = urllib.parse.urlparse(base).hostname

    def call(self, path, method="GET", **params):
        if not path.startswith("/api/"):
            path = "/api/" + path
        data = None
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json"}
        if method == "POST":
            data = urllib.parse.urlencode(params, doseq=True).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            path += ("&" if "?" in path else "?") + urllib.parse.urlencode(params, doseq=True)
        req = urllib.request.Request(self.base.rstrip("/") + path, data=data, headers=headers)
        with urllib.request.urlopen(req, timeout=20, context=CTX) as r:
            return json.loads(r.read())

    def zones(self):
        resp = self.call("zones/list").get("response") or {}
        return {z["name"].lower(): z for z in (resp.get("zones") or [])}

    def options(self, zone):
        return self.call("zones/options/get", zone=zone).get("response") or {}


def pair(args):
    p_base = setting("TECHNITIUM_URL")
    p_pw = setting("TECHNITIUM_PASSWORD")
    if not p_base or not p_pw:
        raise SystemExit("primary credentials missing (TECHNITIUM_URL/_PASSWORD)")
    primary = Server("primary", p_base, p_pw)
    peers = []
    for fqdn in (args.peer or []):
        slug = fqdn.split(".")[0].upper().replace("-", "_")
        base = setting(f"TECHNITIUM_{slug}_URL")
        pw = setting(f"TECHNITIUM_{slug}_PASSWORD")
        if not base or not pw:
            print(f"  ! peer {fqdn}: no TECHNITIUM_{slug}_URL/_PASSWORD; skipped")
            continue
        peers.append(Server(f"peer:{fqdn}", base, pw))
    return primary, peers


def cmd_status(args):
    primary, peers = pair(args)
    for srv in [primary] + peers:
        z = srv.zones()
        cats = [n for n, v in z.items() if v.get("type") == "Catalog"]
        secs = [n for n, v in z.items() if v.get("type") == "SecondaryCatalog"]
        members = sum(1 for n, v in z.items() if v.get("catalog"))
        print(f"{srv.role:24s} {srv.host:28s} zones={len(z):3d} catalog={len(cats)} "
              f"secondarycatalog={len(secs)} members={members}")
        for n in cats + secs:
            print(f"    {z[n].get('type'):16s} {n}  soa={z[n].get('soaSerial')}")
    return 0


def cmd_plan(args):
    primary, peers = pair(args)
    cat = args.catalog
    pz = primary.zones()
    if cat not in pz:
        print(f"catalog zone '{cat}' does not exist on the primary")
        return 2
    unjoined = []
    for name, z in sorted(pz.items()):
        if z.get("type") not in ("Primary", "Forwarder", "Stub"):
            continue
        if name == cat:
            continue
        if primary.options(name).get("catalog"):
            continue
        unjoined.append((name, z.get("type")))
    print(f"primary zones NOT in catalog '{cat}': {len(unjoined)}")
    for name, typ in unjoined:
        print(f"    {typ:10s} {name}")
    for srv in peers:
        sz = srv.zones()
        orphans = [n for n in sorted(sz)
                   if n not in pz and sz[n].get("type") in ("Secondary", "SecondaryForwarder")]
        print(f"{srv.role}: zones present only here (no master on the primary): {len(orphans)}")
        for n in orphans:
            print(f"    {sz[n].get('type'):18s} {n}  soa={sz[n].get('soaSerial')}")
    return 0


def cmd_apply(args):
    primary, peers = pair(args)
    cat = args.catalog
    if cat not in primary.zones():
        print(f"refused: catalog zone '{cat}' does not exist on the primary")
        return 2
    rc = 0
    for name in args.zone:
        name = name.strip().lower()
        if name not in primary.zones():
            print(f"  {name}: not on the primary — skipped")
            rc = 1
            continue
        before = primary.options(name).get("catalog")
        r = primary.call("zones/options/set", method="POST", zone=name, catalog=cat)
        after = primary.options(name).get("catalog")
        good = r.get("status") == "ok" and (after or "") == cat
        print(f"  {name}: {before or 'none'} -> {after or 'none'}  {'ok' if good else 'FAILED'}")
        rc = rc or (0 if good else 1)
    return rc


def _peer_copy_type(primary_type):
    """What a peer should hold for a member of this type."""
    return "SecondaryForwarder" if primary_type == "Forwarder" else "Secondary"


def _wait(pred, limit, step=3):
    """Poll until pred() is truthy. Returns (value, elapsed_seconds) or (None, elapsed)."""
    t0 = time.time()
    while time.time() - t0 < limit:
        v = pred()
        if v:
            return v, round(time.time() - t0, 1)
        time.sleep(step)
    return None, round(time.time() - t0, 1)


def _primary_ip(primary):
    host = urllib.parse.urlparse(primary.base).hostname or ""
    try:
        return socket.gethostbyname(host)
    except OSError:
        return host


def cmd_adopt(args):
    """Join a zone that ALREADY has a peer copy — the two-step adoption, with a fallback.

    Step 1 alone is not enough and is worse than doing nothing: a Secondary the catalog did not
    create survives the member's deletion, so the zone looks converged and is not managed. Step 2
    deletes that copy and lets the SecondaryCatalog recreate its own; the peer has no copy of the
    member for those ~12 s, which is why this is per-zone and not a bulk sweep.
    """
    primary, peers = pair(args)
    cat = args.catalog
    if cat not in primary.zones():
        print(f"refused: catalog zone '{cat}' does not exist on the primary")
        return 2
    rc = 0
    for name in args.zone:
        name = name.strip().lower()
        pz = primary.zones()
        if name not in pz:
            print(f"{name}: not on the primary — skipped")
            rc = 1
            continue
        ptype = pz[name].get("type")
        want = _peer_copy_type(ptype)
        print(f"\n{name}  (primary type={ptype}, peer must hold {want})")
        if not args.apply:
            print(f"  dry run: would join catalog '{cat}', then delete each peer's copy and wait "
                  f"up to {args.timeout}s for the catalog to recreate it")
            continue
        r = primary.call("zones/options/set", method="POST", zone=name, catalog=cat)
        back = primary.options(name).get("catalog")
        if r.get("status") != "ok" or (back or "") != cat:
            print(f"  JOIN FAILED: {r.get('status')} {r.get('errorMessage') or ''} (catalog={back!r})")
            rc = 1
            continue
        print(f"  joined; catalog readback = {back!r}")
        for srv in peers:
            sz = srv.zones()
            before = sz.get(name, {}).get("type")
            if before is None:
                def provisioned(srv=srv, name=name, want=want):
                    z = srv.zones().get(name)
                    return z if z and z.get("type") == want else None
                z, secs = _wait(provisioned, args.timeout)
                print(f"  {srv.role}: no copy to replace; catalog provisioned in {secs}s" if z
                      else f"  {srv.role}: DEGRADED — no copy after {secs}s")
                rc = rc or (0 if z else 1)
                continue
            print(f"  {srv.role}: deleting the out-of-band {before} copy")
            srv.call("zones/delete", method="POST", zone=name)

            def reappeared():
                z = srv.zones().get(name)
                return z if z and z.get("type") == want else None

            z, secs = _wait(reappeared, args.timeout)
            if not z:
                # Never leave the estate without a peer copy: rebuild it by hand.
                fix = srv.call("zones/create", method="POST", zone=name, type=want,
                               primaryNameServerAddresses=_primary_ip(primary),
                               zoneTransferProtocol="Tcp")
                print(f"  {srv.role}: the catalog did NOT recreate it within {secs}s")
                print(f"  {srv.role}: manual restore -> {fix.get('status')} {fix.get('errorMessage') or ''}")
                rc = 1
                continue
            psoa = primary.zones()[name].get("soaSerial")
            ssoa = srv.zones()[name].get("soaSerial")
            same = psoa == ssoa
            print(f"  {srv.role}: re-provisioned as {z.get('type')} in {secs}s, "
                  f"serial primary={psoa} peer={ssoa} {'EQUAL' if same else 'MISMATCH'}")
            rc = rc or (0 if same else 1)
    return rc


def cmd_canary(args):
    """Bounded convergence probe: create a member, expect it on every peer within --timeout,
    delete it, expect it gone within --timeout. Exits non-zero when the pair does not converge.

    This is where "fail or mark degraded when replication lags" belongs. Putting it on the
    provisioning path would make a DNS delay fail a VM deployment; a canary makes the same
    assertion without coupling, and it is the thing to run on a timer.
    """
    primary, peers = pair(args)
    cat = args.catalog
    if cat not in primary.zones():
        print(f"refused: catalog zone '{cat}' does not exist on the primary")
        return 2
    stamp = int(time.time())
    zone = f"canary-{stamp}.{args.namespace}"
    ns = [primary.host] + [urllib.parse.urlparse(p.base).hostname for p in peers]
    print(f"canary member : {zone}")
    print(f"catalog       : {cat}")
    print(f"nameservers   : {', '.join(n for n in ns if n)}")
    failures = []
    try:
        r = primary.call("zones/create", method="POST", zone=zone, type="Primary",
                         primaryNameServerAddresses=",".join(n for n in ns if n), catalog=cat)
        print(f"create        : {r.get('status')} {r.get('errorMessage') or ''}")
        if r.get("status") != "ok":
            return 1
        back = primary.options(zone).get("catalog")
        print(f"membership    : {back!r}")
        if (back or "") != cat:
            failures.append("membership read-back did not match")
        primary.call("zones/options/set", method="POST", zone=zone,
                     zoneTransfer="AllowOnlyZoneNameServers", notify="ZoneNameServers")
        for fqdn in ns:
            if fqdn:
                primary.call("zones/records/add", method="POST", zone=zone, domain=zone,
                             type="NS", nameServer=fqdn, ttl="3600")
        want = "Secondary"
        for srv in peers:
            def provisioned(srv=srv, zone=zone, want=want):
                z = srv.zones().get(zone)
                return z if z and z.get("type") == want else None
            z, secs = _wait(provisioned, args.timeout)
            if not z:
                failures.append(f"{srv.role}: not provisioned within {args.timeout}s")
                print(f"{srv.role:22s}: DEGRADED — not provisioned within {secs}s")
                continue
            psoa, ssoa = primary.zones()[zone].get("soaSerial"), srv.zones()[zone].get("soaSerial")
            ok = psoa == ssoa
            print(f"{srv.role:22s}: {z.get('type')} in {secs}s, serial {psoa}/{ssoa} "
                  f"{'EQUAL' if ok else 'MISMATCH'}")
            if not ok:
                failures.append(f"{srv.role}: serial mismatch {psoa}/{ssoa}")
    finally:
        primary.call("zones/delete", method="POST", zone=zone)
        for srv in peers:
            gone, secs = _wait(lambda: zone not in srv.zones(), args.timeout)
            print(f"{srv.role:22s}: retired in {secs}s" if gone
                  else f"{srv.role:22s}: DEGRADED — copy still present after {secs}s")
            if not gone:
                failures.append(f"{srv.role}: member not retired within {args.timeout}s")
                srv.call("zones/delete", method="POST", zone=zone)
    if failures:
        print("\nRESULT: DEGRADED")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("\nRESULT: converged within the bound")
    return 0


def cmd_verify(args):
    primary, peers = pair(args)
    cat = args.catalog
    pz = primary.zones()
    members = [n for n, z in pz.items() if (z.get("catalog") or "") == cat]
    print(f"members of '{cat}': {len(members)}")
    bad = 0

    def marker(srv, name):
        """The ownership TXT that must exist on every authoritative copy of an ours-zone."""
        try:
            r = srv.call("zones/records/get", zone=name, domain=f"_cloudstack-owner.{name}",
                         type="TXT", filter="TXT")
        except Exception as e:
            return f"ERR {type(e).__name__}"
        recs = (r.get("response") or {}).get("records") or []
        return "present" if recs else "absent"

    for srv in peers:
        sz = srv.zones()
        for name in sorted(members):
            s = sz.get(name)
            if not s:
                print(f"  {name}: ABSENT on {srv.role} (not provisioned yet)")
                bad += 1
                continue
            if s.get("soaSerial") != pz[name].get("soaSerial"):
                print(f"  {name}: SERIAL MISMATCH primary={pz[name].get('soaSerial')} "
                      f"{srv.role}={s.get('soaSerial')}")
                bad += 1
            # SOA equality says the zone data matches; the marker is a record, so check it too
            pm, sm = marker(primary, name), marker(srv, name)
            if pm != sm:
                print(f"  {name}: OWNERSHIP MARKER primary={pm} {srv.role}={sm}")
                bad += 1
    print("converged" if bad == 0 else f"{bad} member/peer pairs not converged")
    return 0 if bad == 0 else 1


def cmd_create_catalog(args):
    primary, peers = pair(args)
    cat = args.catalog
    print(f"catalog zone   : {cat}")
    print(f"primary        : {primary.host}")
    print(f"secondary ips  : {', '.join(args.secondary_ip or [])}")
    if not args.apply:
        print("dry run — re-run with --apply to create")
        return 0
    if cat in primary.zones():
        print("already exists on the primary")
    else:
        r = primary.call("zones/create", method="POST", zone=cat, type="Catalog")
        print("create:", r.get("status"), r.get("errorMessage") or "")
    ips = ",".join(args.secondary_ip or [])
    # The catalog must be transferable to the peer and to nobody else. A new Catalog zone is born
    # zoneTransfer=Deny + notify=None, which silently provisions nothing; and leaving it on
    # zoneTransfer=Allow publishes the member list to anything that can reach tcp/53.
    r = primary.call("zones/options/set", method="POST", zone=cat,
                     queryAccess="AllowOnlyPrivateNetworks",
                     zoneTransfer="UseSpecifiedNetworkACL", zoneTransferNetworkACL=ips,
                     notify="SpecifiedNameServers", notifyNameServers=ips)
    o = primary.options(cat)
    print("options:", r.get("status"), "zoneTransfer=%r notify=%r notifyNS=%r"
          % (o.get("zoneTransfer"), o.get("notify"), o.get("notifyNameServers")))
    for srv in peers:
        if cat in srv.zones():
            print(f"{srv.role}: SecondaryCatalog already present")
            continue
        ip = urllib.parse.urlparse(primary.base).hostname or ""
        try:
            ip = socket.gethostbyname(ip)
        except OSError:
            pass
        r = srv.call("zones/create", method="POST", zone=cat, type="SecondaryCatalog",
                     primaryNameServerAddresses=ip)
        print(f"{srv.role}: create SecondaryCatalog -> {r.get('status')} {r.get('errorMessage') or ''}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--peer", action="append", help="peer FQDN (default: ns2.example.internal)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("status", help="read-only: catalog inventory on every server")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("plan", help="read-only: zones not in the catalog, and peer-only debris")
    s.add_argument("--catalog", default="catalog.example.internal")
    s.set_defaults(func=cmd_plan)

    s = sub.add_parser("apply", help="join EXPLICITLY NAMED zones to the catalog (writes)")
    s.add_argument("--catalog", default="catalog.example.internal")
    s.add_argument("--zone", action="append", required=True, help="zone name; repeat per zone")
    s.set_defaults(func=cmd_apply)

    s = sub.add_parser("adopt", help="adopt an ALREADY-replicated zone: join, then replace its peer copy (writes)")
    s.add_argument("--catalog", default="catalog.example.internal")
    s.add_argument("--zone", action="append", required=True, help="zone name; repeat per zone")
    s.add_argument("--timeout", type=int, default=45, help="seconds to wait for the catalog to act")
    s.add_argument("--apply", action="store_true", help="actually do it; default is a dry run")
    s.set_defaults(func=cmd_adopt)

    s = sub.add_parser("canary", help="bounded convergence check: create, converge, retire")
    s.add_argument("--catalog", default="catalog.example.internal")
    s.add_argument("--namespace", default="dns-canary.invalid")
    s.add_argument("--timeout", type=int, default=45)
    s.set_defaults(func=cmd_canary)

    s = sub.add_parser("verify", help="read-only: SOA serials and ownership markers on every peer")
    s.add_argument("--catalog", default="catalog.example.internal")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("create-catalog", help="one-time: create the Catalog + each SecondaryCatalog")
    s.add_argument("--catalog", default="catalog.example.internal")
    s.add_argument("--secondary-ip", action="append", required=True)
    s.add_argument("--apply", action="store_true")
    s.set_defaults(func=cmd_create_catalog)

    args = ap.parse_args()
    if not args.peer:
        args.peer = ["ns2.example.internal"]
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
