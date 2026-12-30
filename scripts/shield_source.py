#!/usr/bin/env python3
"""Build the exact canonical request source used by XHS 9.57.0 libxyass.

Verified by live native instrumentation (see analysis/protocol_signing_round2_2026-12-22.md):

    source = encodedPath + encodedQuery
           + "".join(header_values_sorted_by_header_name)
           + body

Only eight request headers participate, sorted by header name:
    xy-business-params, xy-common-params, xy-direction,
    xy-live-net-bandwidth, xy-live-net-networktype, xy-platform-info,
    xy-scene, xy-tt

The values are concatenated directly (no separators). Missing/empty headers are
omitted. HTTP method, host and scheme are NOT part of the canonical source.

Note: this script only constructs the canonical source. It does not yet contain
the native request-digest function (source16), which is still being reverse
engineered; see the report for the remaining gap.
"""
from __future__ import annotations

import argparse
import json
import urllib.parse

INCLUDED_HEADERS = (
    "xy-business-params",
    "xy-common-params",
    "xy-direction",
    "xy-live-net-bandwidth",
    "xy-live-net-networktype",
    "xy-platform-info",
    "xy-scene",
    "xy-tt",
)


def make_platform_info(device_id: str, build: str = "9570805") -> str:
    """Native-generated default value of the xy-platform-info header."""
    return "platform=android&build=%s&deviceId=%s" % (build, device_id)


def build_source(url: str, headers: dict[str, str], body: str = "") -> bytes:
    """Return the exact bytes of the canonical request source.

    ``url`` may already contain percent-encoding; urlsplit keeps it intact.
    ``headers`` keys are matched case-insensitively; only the eight included
    headers are used. ``body`` is appended as UTF-8 at the very end.
    """
    parts = urllib.parse.urlsplit(url)
    path = parts.path
    query = parts.query

    lower = {k.lower(): v for k, v in headers.items() if v is not None and v != ""}
    header_concat = "".join(lower[name] for name in INCLUDED_HEADERS if name in lower)

    source = path + query + header_concat + (body or "")
    return source.encode("utf-8")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True)
    ap.add_argument("--body", default="")
    ap.add_argument("--header", action="append", default=[], metavar="NAME:VALUE")
    ap.add_argument("--device-id", default="", help="generate xy-platform-info if not supplied in --header")
    args = ap.parse_args()

    headers: dict[str, str] = {}
    for item in args.header:
        k, v = item.split(":", 1)
        headers[k.strip()] = v
    if args.device_id and not any(k.lower() == "xy-platform-info" for k in headers):
        headers["xy-platform-info"] = make_platform_info(args.device_id)

    source = build_source(args.url, headers, args.body)
    print(json.dumps({
        "source_utf8": source.decode("utf-8"),
        "source_len": len(source),
        "source_hex": source.hex(),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
