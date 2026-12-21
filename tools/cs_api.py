#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns

"""CloudStack API helper with proper HMAC-SHA1 signing.

CREDENTIALS ARE NOT STORED IN THIS FILE.

Credential source policy:
  CLOUDSTACK_REQUIRE_CREDENTIAL_FILE must be 1, and CLOUDSTACK_CREDENTIALS_FILE must name
  the protected mode-0600 file. Missing, unsafe, or malformed files fail closed. Environment
  key pairs and alternate credential files are never accepted.

No CloudMonkey or other credential fallback is available; missing sources fail closed.

The credentials file must be mode 0600 and contain:
    CLOUDSTACK_API_KEY=...
    CLOUDSTACK_SECRET_KEY=...

Keep the credential file mode 0600 and outside any repository; see the README's
"Credentials and key management" section for rotation.
"""
import base64
import hashlib
import hmac
import json
import os
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = "http://localhost:8080/client/api"

CENTRAL_DIR = os.path.expanduser("~/.config/cloudstack-technitium")


class CredentialSourceError(RuntimeError):
    """A discovered credential source is unsafe or malformed and must fail closed."""


def _load_credentials():
    """Return (api_key, secret_key) from the required protected file only."""
    if os.environ.get("CLOUDSTACK_REQUIRE_CREDENTIAL_FILE") != "1":
        raise CredentialSourceError("protected credential-file mode is required")
    path = os.environ.get("CLOUDSTACK_CREDENTIALS_FILE")
    if not path:
        raise CredentialSourceError("required credential file is unavailable")
    try:
        info = os.lstat(path)
    except OSError:
        raise CredentialSourceError("required credential file is unavailable")
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or
            stat.S_IMODE(info.st_mode) != 0o600):
        raise CredentialSourceError("required credential file is unsafe")
    vals = {}
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    raise CredentialSourceError("credential file is malformed")
                k, v = line.split("=", 1)
                vals[k.strip()] = v.strip()
    except OSError:
        raise CredentialSourceError("credential file is unreadable")
    if vals.get("CLOUDSTACK_API_KEY") and vals.get("CLOUDSTACK_SECRET_KEY"):
        return vals["CLOUDSTACK_API_KEY"], vals["CLOUDSTACK_SECRET_KEY"]
    raise CredentialSourceError("credential file is incomplete")


def cs_api(command, **kwargs):
    api_key, secret_key = _load_credentials()
    params = {"command": command, "apikey": api_key, "response": "json"}
    params.update(kwargs)

    # CloudStack signing:
    #  1. sort params by key (case-insensitive)
    #  2. build the query string with lowercase keys and URL-encoded lowercase values
    #  3. HMAC-SHA1 sign the query string
    items = sorted(params.items(), key=lambda x: x[0].lower())
    query_parts = []
    for k, v in items:
        # the SIGNED string must match CloudStack's server-side algorithm,
        # which lowercases the value and percent-encodes it with LOWERCASE hex:
        #   paramName.toLowerCase() + "=" + URLEncoder.encode(value,"UTF-8")
        #                                          .replace("+","%20").toLowerCase()
        # Verified against the live server, one character class at a time:
        #   * plain / dots        -> raw works
        #   * space               -> must be %20 (quote_plus's '+' -> 401)
        #   * ',' ':' '/' '(' ')' -> must be %2c %3a %2f %28 %29 (lowercase hex; an uppercase
        #                            %2C -> 401)
        #   * '*' stays raw (Java's URLEncoder does not encode it)
        # The WIRE, however, must keep the ORIGINAL case — lowercasing it breaks command
        # dispatch (the server answers 401, which reads like a credential fault) — and must
        # leave ',' raw, which is the one form the server accepted for list-valued params.
        encoded_val = urllib.parse.quote(str(v).lower(), safe="*").lower()
        query_parts.append(f"{k.lower()}={encoded_val}")
    query_str = "&".join(query_parts)

    sig = hmac.new(secret_key.encode("utf-8"), query_str.encode("utf-8"),
                   hashlib.sha1).digest()
    params["signature"] = base64.b64encode(sig).decode("utf-8")

    # Wire: original case, comma raw, everything else percent-encoded.
    wire = "&".join(f"{k.lower()}={urllib.parse.quote(str(v), safe='*,')}"
                    for k, v in items)
    url = (BASE_URL + "?" + wire +
           "&signature=" + urllib.parse.quote(params["signature"], safe=""))
    try:
        resp = urllib.request.urlopen(url)
        payload = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        # CloudStack returns its error envelope in the body even on HTTP failures.
        try:
            err = json.loads(body).get("errorresponse", {})
            raise CloudStackError(e.code, err.get("errortext") or body[:300])
        except (ValueError, AttributeError):
            raise CloudStackError(e.code, body[:300])

    # A 200 response can still be a failure: permission denials, invalid parameters and
    # not-found all arrive as {"errorresponse": {...}}. Returning that silently made callers
    # treat "was refused" as "succeeded" — which is how a security test reports a false pass.
    if isinstance(payload, dict):
        # CloudStack reports failures two different ways: a top-level "errorresponse" envelope,
        # and - more often - errorcode/errortext nested inside the COMMAND's own response key
        # (e.g. {"creatednsrecordresponse": {"errorcode": 530, "errortext": ...}}). Only checking
        # the first shape let refusals come back as ordinary dicts, which is exactly how an
        # authorization test reports a false pass.
        candidates = [payload.get("errorresponse")] if "errorresponse" in payload else []
        candidates += [v for v in payload.values() if isinstance(v, dict)]
        for err in candidates:
            if isinstance(err, dict) and err.get("errorcode") not in (None, 200, "200"):
                raise CloudStackError(err.get("errorcode"), err.get("errortext", "unknown error"))
    return payload


class CloudStackError(RuntimeError):
    """An API call that CloudStack rejected, whether by HTTP status or by error envelope."""

    def __init__(self, code, text):
        self.code = code
        self.text = text
        super().__init__(f"CloudStack error {code}: {text}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: cs_api.py <command> [key=value ...]")
        sys.exit(1)
    command = sys.argv[1]
    kwargs = {}
    for arg in sys.argv[2:]:
        if "=" in arg:
            k, v = arg.split("=", 1)
            kwargs[k] = v
    try:
        print(json.dumps(cs_api(command, **kwargs), indent=2))
    except CredentialSourceError:
        print(json.dumps({"error": "credential-source-refused"}), file=sys.stderr)
        sys.exit(2)
    except CloudStackError as e:
        code = str(e.code)
        if not code.isdigit():
            code = "unknown"
        print(json.dumps({"error": "cloudstack-api-%s" % code}), file=sys.stderr)
        sys.exit(2)
