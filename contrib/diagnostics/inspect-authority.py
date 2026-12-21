#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns

"""Read-only Technitium primary/secondary zone diagnostics.

Reads ~/.config/cloudstack-technitium/technitium.env by default. It never prints credentials, response
bodies, or record contents; output is limited to zone/type/options/record-presence summaries.
"""
import argparse
import json
import os
import pathlib
import ssl
import urllib.parse
import urllib.request


def load_env(path):
    values = {}
    for raw in pathlib.Path(path).read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def call(base, path, params, token=None):
    data = urllib.parse.urlencode(params).encode()
    request = urllib.request.Request(base.rstrip("/") + path, data=data, method="POST")
    request.add_header("Accept", "application/json")
    request.add_header("Content-Type", "application/x-www-form-urlencoded")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(request, timeout=10, context=ssl.create_default_context()) as response:
        return json.loads(response.read())


def login(base, user, password):
    result = call(base, "/api/user/login", {"user": user, "pass": password})
    token = result.get("token") or result.get("response", {}).get("token")
    if not token:
        raise RuntimeError("login did not return a token")
    return token


def inspect(label, base, token, zones):
    listed = call(base, "/api/zones/list", {}, token).get("response", {}).get("zones", [])
    by_name = {str(zone.get("name", "")).rstrip(".").lower(): zone for zone in listed}
    catalogs = call(base, "/api/zones/catalogs/list", {}, token).get("response", {}).get("catalogZoneNames", []) or []
    settings = call(base, "/api/settings/get", {}, token).get("response", {})
    transfer_networks = settings.get("zoneTransferAllowedNetworks") or []
    notify_networks = settings.get("notifyAllowedNetworks") or []
    print(f"server={label} zones={len(by_name)} catalogs={len(catalogs)} "
          f"transfer_allowed_networks={len(transfer_networks)} notify_allowed_networks={len(notify_networks)}")
    for requested in zones:
        name = requested.rstrip(".").lower()
        zone = by_name.get(name)
        if not zone:
            print(f"  zone={name} present=no")
            continue
        options = call(base, "/api/zones/options/get", {"zone": name}, token).get("response", {})
        marker = call(base, "/api/zones/records/get", {
            "zone": name, "domain": "_cloudstack-owner." + name, "type": "TXT"
        }, token).get("response", {}).get("records", []) or []
        print("  zone={} present=yes type={} disabled={} catalog={} transfer={} notify={} marker_count={}".format(
            name, zone.get("type"), options.get("disabled"), options.get("catalog"),
            options.get("zoneTransfer"), options.get("notify"), len(marker)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("zones", nargs="+")
    parser.add_argument("--credentials", default=os.path.expanduser("~/.config/cloudstack-technitium/technitium.env"))
    args = parser.parse_args()
    env = load_env(args.credentials)
    primary_url = env["TECHNITIUM_URL"]
    secondary_url = env["TECHNITIUM_PEER_URL"]
    primary_token = env["TECHNITIUM_TOKEN"]
    secondary_token = login(secondary_url, env["TECHNITIUM_USER"], env["TECHNITIUM_PEER_PASSWORD"])
    inspect("primary", primary_url, primary_token, args.zones)
    inspect("secondary", secondary_url, secondary_token, args.zones)


if __name__ == "__main__":
    main()
