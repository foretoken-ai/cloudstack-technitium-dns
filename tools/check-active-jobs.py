#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rob Osterman, Foretoken AI (https://foretoken.ai)
# Part of cloudstack-technitium-dns: https://github.com/foretoken-ai/cloudstack-technitium-dns

"""Print the number of in-progress CloudStack async jobs using the public API.

Intended for apply-package-patches.sh:
  JOB_CHECK_CMD='/path/to/check-active-jobs.py' ./apply-package-patches.sh --apply

Credentials are resolved by cs_api.py. No database connection or SQL is used. The command pages
until exhaustion and refuses an implausibly large result rather than silently checking one page.
"""
from cs_api import CloudStackError, cs_api

PAGE_SIZE = 500
MAX_PAGES = 100


def main():
    active = 0
    for page in range(1, MAX_PAGES + 1):
        try:
            payload = cs_api("listAsyncJobs", listall="true", pagesize=PAGE_SIZE, page=page)
        except CloudStackError as exc:
            raise SystemExit(f"CloudStack API job check failed: status {exc.code}")
        response = payload.get("listasyncjobsresponse", {})
        jobs = response.get("asyncjob") or []
        for job in jobs:
            state = job.get("jobstatus")
            if state in (0, "0", "IN_PROGRESS", "InProgress"):
                active += 1
        if len(jobs) < PAGE_SIZE:
            print(active)
            return
    raise SystemExit(f"CloudStack API job check exceeded {MAX_PAGES * PAGE_SIZE} jobs")


if __name__ == "__main__":
    main()
