"""Low-volume, no-profile, single-request link checks for the draft KITPro registry.

Checks are evidence of HTTP accessibility only. They do not prove a company
received a privacy request, that an opt-out works, or that a user has exposure.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path

from backend import discovery


def check(url: str) -> dict:
    if not url.startswith("https://"):
        return {"url": url, "status": "invalid_scheme"}
    try:
        parsed, ip, port = discovery.resolve_and_validate_ssrf_target(url)
        conn = discovery._PinnedHTTPSConnection(
            parsed.hostname or "",
            ip,
            port,
            timeout=6,
            context=ssl.create_default_context(),
        )
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        try:
            conn.request(
                "HEAD",
                path,
                headers={
                    "Host": parsed.netloc,
                    "User-Agent": "KITPro-Registry-Qualification/0.1 (no consumer data)",
                    "Connection": "close",
                },
            )
            response = conn.getresponse()
            return {
                "url": url,
                "status": "http",
                "http_status": response.status,
                "location": (response.getheader("Location") or "")[:300],
            }
        finally:
            conn.close()
    except Exception as exc:
        return {"url": url, "status": "error", "error_type": type(exc).__name__}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--budget", type=int, default=100)
    parser.add_argument("--pace", type=float, default=0.4)
    args = parser.parse_args()
    payload = json.loads(args.registry.read_text())
    records = payload["brokers"]
    urls = list(dict.fromkeys(b["rights_url"] for b in records if b["rights_url"]))[
        : max(0, min(args.budget, 500))
    ]
    results: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = []
        for url in urls:
            futures.append(pool.submit(check, url))
            time.sleep(max(0.25, args.pace))
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda item: item["url"])
    output = {
        "schema": "registry-link-check.v1",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "method": "HEAD, no redirects, no consumer data, one request per URL",
        "results": results,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + "\n")
    summary = {
        "total": len(results),
        "http_2xx": sum(200 <= r.get("http_status", 0) < 300 for r in results),
        "http_3xx": sum(300 <= r.get("http_status", 0) < 400 for r in results),
        "other": sum(
            r["status"] != "http" or r.get("http_status", 0) >= 400 for r in results
        ),
    }
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
