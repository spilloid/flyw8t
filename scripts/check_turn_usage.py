#!/usr/bin/env python3
"""Read aggregate TURN usage. No media, session data, TURN keys or write APIs."""

import argparse
import datetime as dt
import http.client
import json
import math
import os
import re
import sys

GB = 1_000_000_000
MAX_RESPONSE = 65536
SUMMARY = re.compile(
    r"allocations=(\d+) finished_rx_bytes=(\d+) finished_tx_bytes=(\d+) dropped=(\d+)",
    re.ASCII,
)


class Unavailable(Exception):
    """Only fixed operator guidance is safe to print."""


def fetch(account, token, first_day, today):
    if not re.fullmatch(r"[0-9a-fA-F]{32}", account):
        raise Unavailable("Set CLOUDFLARE_ACCOUNT_ID for the Realtime account.")
    if not re.fullmatch(r"[!-~]{16,4096}", token):
        raise Unavailable("Set CLOUDFLARE_ANALYTICS_TOKEN with Account Analytics read access.")
    # A single ungrouped total avoids query-time sampling from high-cardinality
    # dimensions. The dataset may still be sampled at collection.
    query = """query {
      viewer {
        accounts(filter: {accountTag: "%s"}) {
          callsTurnUsageAdaptiveGroups(
            limit: 1
            filter: {date_geq: "%s", date_leq: "%s"}
          ) { sum { egressBytes } }
        }
      }
    }""" % (account, first_day.isoformat(), today.isoformat())
    # Fixed host, platform TLS verification, no redirects, no retries with
    # broader credentials and no account or provider response in output.
    connection = http.client.HTTPSConnection("api.cloudflare.com", timeout=8)
    try:
        connection.request(
            "POST", "/client/v4/graphql", json.dumps({"query": query}),
            {"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise Unavailable("Check Cloudflare analytics permissions and API availability.")
        body = response.read(MAX_RESPONSE + 1)
        if len(body) > MAX_RESPONSE:
            raise Unavailable("Cloudflare response exceeded the size limit.")
        return json.loads(body)
    finally:
        connection.close()


def egress(data):
    if data.get("errors") not in (None, []):
        raise Unavailable("Cloudflare returned analytics errors. Check permissions and date range.")
    accounts = data["data"]["viewer"]["accounts"]
    if not isinstance(accounts, list) or len(accounts) != 1:
        raise Unavailable("Expected exactly one accessible Realtime account.")
    totals = accounts[0]["callsTurnUsageAdaptiveGroups"]
    if not isinstance(totals, list) or len(totals) != 1:
        raise Unavailable("TURN totals missing or ambiguous. Verify analytics coverage.")
    value = totals[0]["sum"]["egressBytes"]
    if type(value) not in (float, int) or not math.isfinite(value) or value < 0:
        raise Unavailable("Invalid TURN egress total.")
    return math.ceil(value)


def cloudflare(threshold_gb, today):
    # Cover any monthly cycle ending today, including month-boundary usage.
    first_day = today - dt.timedelta(days=30)
    total = egress(fetch(
        os.getenv("CLOUDFLARE_ACCOUNT_ID", ""),
        os.getenv("CLOUDFLARE_ANALYTICS_TOKEN", ""),
        first_day, today,
    ))
    limit = threshold_gb * GB
    return {
        "provider": "cloudflare", "from_utc": first_day.isoformat(),
        "through_utc": today.isoformat(), "turn_egress_bytes_estimate": total,
        "alert_bytes": limit, "includes_sfu": False, "billing_cap": False,
        "alert": total >= limit,
    }


def coturn(line, alert_allocations, alert_drops):
    match = SUMMARY.fullmatch(line.strip())
    if not match:
        raise Unavailable("Expected the coturn allocation and byte counter summary on stdin.")
    allocations, rx, tx, dropped = map(int, match.groups())
    return {
        "provider": "coturn", "allocations": allocations, "finished_rx_bytes": rx,
        "finished_tx_bytes": tx, "dropped": dropped,
        "alert": allocations >= alert_allocations or dropped >= alert_drops,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    providers = parser.add_subparsers(dest="provider", required=True)
    cf = providers.add_parser("cloudflare", help="31 UTC days of sampled account TURN egress")
    cf.add_argument("--alert-gb", type=int, default=500, help="decimal GB, default 500")
    local = providers.add_parser("coturn", help="read an aggregate usage.sh summary from stdin")
    local.add_argument("--alert-allocations", type=int, required=True)
    local.add_argument("--alert-drops", type=int, default=1)
    args = parser.parse_args(argv)
    try:
        if args.provider == "cloudflare":
            if not 1 <= args.alert_gb < 1000:
                raise Unavailable("Set a TURN alert below 1000 GB, reserving room for SFU.")
            result = cloudflare(args.alert_gb, dt.datetime.now(dt.timezone.utc).date())
        else:
            if min(args.alert_allocations, args.alert_drops) < 1:
                raise Unavailable("Set positive coturn alert thresholds.")
            result = coturn(sys.stdin.read(1025), args.alert_allocations, args.alert_drops)
    except Unavailable as error:
        print(str(error), file=sys.stderr)
        return 2
    except (OSError, http.client.HTTPException, KeyError, AttributeError, TypeError,
            ValueError, OverflowError, RecursionError):
        print("TURN usage unavailable. Verify network access and response format.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 1 if result["alert"] else 0


if __name__ == "__main__":
    sys.exit(main())
