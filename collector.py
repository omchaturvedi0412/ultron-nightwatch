"""Bounded collection of public metadata from an approved host."""
import hashlib
import math
import time
from datetime import datetime, timezone

import requests

CHECK_PATHS = [
    "/robots.txt",
    "/.well-known/security.txt",
    "/sitemap.xml",
]


def fetch_public_metadata(host, config):
    if not isinstance(config, dict):
        raise SystemExit("Invalid metadata configuration.")

    limits = config.get("limits", {})
    if not isinstance(limits, dict):
        raise SystemExit("SCOPE BLOCKED: limits must be a dictionary.")

    def numeric_limit(name, default, converter):
        value = limits.get(name, default)

        if converter is int:
            valid_type = isinstance(value, int) and not isinstance(value, bool)
        else:
            valid_type = (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
            )

        if not valid_type:
            raise SystemExit(f"SCOPE BLOCKED: invalid limit: {name}")

        try:
            converted = converter(value)
        except (TypeError, ValueError, OverflowError):
            raise SystemExit(f"SCOPE BLOCKED: invalid limit: {name}")

        if isinstance(converted, float) and not math.isfinite(converted):
            raise SystemExit(f"SCOPE BLOCKED: invalid limit: {name}")

        return converted

    delay = max(3.0, numeric_limit("delay_seconds", 3, float))
    timeout = min(15, max(5, numeric_limit("timeout_seconds", 10, int)))
    max_requests = min(3, max(1, numeric_limit("max_requests", 3, int)))
    budget_seconds = max(
        1.0, numeric_limit("budget_seconds", 45, float)
    )
    deadline = time.monotonic() + budget_seconds

    results = []
    session = requests.Session()

    try:
        session.headers.update({
            "User-Agent": "Om-Nightwatch-Passive-Research/1.0",
            "Accept": "text/plain, application/xml, text/xml, */*",
        })

        for index, path in enumerate(CHECK_PATHS[:max_requests]):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                print("Runtime budget exhausted; stopping metadata collection.")
                break

            if index:
                time.sleep(min(delay, remaining))

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                print("Runtime budget exhausted; stopping metadata collection.")
                break

            url = f"https://{host}{path}"
            item = {
                "evidence_id": f"E{index + 1:03d}",
                "url": url,
                "method": "GET",
                "requested_at_utc": datetime.now(timezone.utc).isoformat(),
                "redirects_followed": False,
            }

            response = None
            try:
                response = session.get(
                    url,
                    timeout=min(timeout, max(0.1, remaining)),
                    allow_redirects=False,
                    stream=True,
                )

                item["status_code"] = response.status_code
                item["content_type"] = response.headers.get("Content-Type", "")
                item["server_header"] = response.headers.get("Server", "")
                item["redirect_present"] = (
                    300 <= response.status_code < 400
                )

                safe_headers = (
                    "Content-Type",
                    "Server",
                    "Cache-Control",
                    "Strict-Transport-Security",
                    "Content-Security-Policy",
                    "X-Content-Type-Options",
                    "X-Frame-Options",
                    "Referrer-Policy",
                )

                item["response_headers"] = {
                    name: response.headers[name]
                    for name in safe_headers
                    if name in response.headers
                }

                chunks = []
                total = 0
                collection_complete = True

                for chunk in response.iter_content(chunk_size=3000):
                    if time.monotonic() >= deadline:
                        item["runtime_budget_exhausted"] = True
                        collection_complete = False
                        break

                    if not chunk:
                        continue

                    remaining = 3000 - total
                    chunks.append(chunk[:remaining])
                    total += min(len(chunk), remaining)

                    if total >= 3000:
                        break

                if time.monotonic() >= deadline:
                    item["runtime_budget_exhausted"] = True
                    collection_complete = False

                item["collection_complete"] = collection_complete
                item["collection_status"] = (
                    "complete" if collection_complete
                    else "partial_runtime_budget"
                )

                body_bytes = b"".join(chunks)
                item["body_excerpt"] = body_bytes.decode(
                    "utf-8", errors="replace"
                )[:3000]

                stored_excerpt = item["body_excerpt"].encode("utf-8")
                item["body_excerpt_sha256"] = hashlib.sha256(
                    stored_excerpt
                ).hexdigest()
                item["body_excerpt_characters"] = len(
                    item["body_excerpt"]
                )

            except requests.RequestException as exc:
                item["error"] = type(exc).__name__

            finally:
                if response is not None:
                    response.close()

            results.append(item)
            print(
                f"[{len(results)}/{max_requests}] {path}: "
                f"{item.get('status_code', item.get('error', 'unknown'))}"
            )

    finally:
        session.close()

    return results
