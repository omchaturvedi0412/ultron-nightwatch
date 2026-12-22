"""Build a sample report from made-up data. Sends no network requests."""
import hashlib
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import reporting


def record(number, path, status, body):
    return {
        "evidence_id": f"E{number:03d}",
        "url": f"https://demo.example{path}",
        "method": "GET",
        "requested_at_utc": "2026-01-01T00:00:00+00:00",
        "status_code": status,
        "content_type": "text/plain",
        "body_excerpt": body,
        "body_excerpt_sha256": hashlib.sha256(body.encode()).hexdigest(),
        "collection_complete": True,
        "redirects_followed": False,
    }


results = [
    record(1, "/robots.txt", 200, "User-agent: *\nDisallow: /private"),
    record(2, "/.well-known/security.txt", 404, "Not found"),
]
analysis = {
    "status": "available",
    "observations": [
        {"claim": "robots.txt returned HTTP 200", "evidence_ids": ["E001"]}
    ],
    "cannot_conclude": ["Whether /private exists."],
    "policy_checks": ["Review the live program policy."],
}

with tempfile.TemporaryDirectory() as directory:
    reporting.BASE = Path(directory)
    _, markdown = reporting.write_reports("synthetic-demo", "demo.example", results, analysis)
    shutil.copy(markdown, ROOT / "examples" / "sample_report.md")

print("Wrote examples/sample_report.md")
