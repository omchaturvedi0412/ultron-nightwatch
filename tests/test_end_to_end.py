"""Offline end-to-end tests: synthetic HTTP responses, temporary report folder."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

import nightwatch
from reporting import calculate_risk_score

FAKE_KEY = "test-key-must-not-leak"


def fake_response(status, body=b""):
    response = MagicMock()
    response.status_code = status
    response.headers = {"Content-Type": "text/plain"}
    response.iter_content.return_value = [body]
    return response


class EndToEndTests(unittest.TestCase):
    def run_pipeline(self, groq):
        session = MagicMock()
        session.get.side_effect = [
            fake_response(200, b"User-agent: *\nDisallow: /private"),
            fake_response(404),
            requests.Timeout(),
        ]
        output = io.StringIO()

        with tempfile.TemporaryDirectory() as directory, \
                patch("reporting.BASE", Path(directory)), \
                patch("collector.requests.Session", return_value=session), \
                patch("ai_analysis.requests.post", **groq), \
                patch("collector.time.sleep"), \
                patch.dict(os.environ, {"GROQ_API_KEY": FAKE_KEY}), \
                redirect_stdout(output):
            nightwatch.run_passive_pipeline(
                "affirm", "sandbox.affirm.com", {"limits": {}}
            )
            reports = Path(directory) / "reports"
            json_text = next(reports.glob("*.json")).read_text(encoding="utf-8")
            md_text = next(reports.glob("*.md")).read_text(encoding="utf-8")

        for text in (json_text, md_text, output.getvalue()):
            self.assertNotIn(FAKE_KEY, text)
        self.assertNotIn("\\n=====", output.getvalue())
        return json.loads(json_text), md_text

    def test_successful_run(self):
        answer = {
            "observations": [
                {"claim": "robots.txt returned HTTP 200", "evidence_ids": ["E001"]}
            ],
            "cannot_conclude": [],
            "policy_checks": [],
        }
        reply = MagicMock()
        reply.status_code = 200
        reply.json.return_value = {
            "choices": [{"message": {"content": json.dumps(answer)}}]
        }

        payload, markdown = self.run_pipeline({"return_value": reply})

        self.assertEqual(payload["request_count"], 3)
        self.assertEqual(payload["report_validation"]["status"], "pass")
        self.assertEqual(payload["results"][2]["error"], "Timeout")
        self.assertEqual(
            payload["ai_claim_validation"]["observations"][0]["verification"],
            "requires_manual_review",
        )
        self.assertIn("E003", markdown)
        self.assertLess(
            markdown.index("## Raw observations"),
            markdown.index("## Automated interpretation"),
        )
        self.assertIn("## Human review checklist", markdown)
        self.assertIn("E003: request failed (Timeout)", markdown)

    def test_header_differences_and_duplicates_stay_low(self):
        correlation = {"correlations": [
            {
                "security_header_differences": [{}] * 5,
                "exact_excerpt_duplicate": True,
            }
        ] * 3}

        risk = calculate_risk_score([], {"observations": []}, correlation)

        self.assertEqual(risk["risk_score"], 15)
        self.assertEqual(risk["risk_level"], "low")

    def test_ai_failure_still_writes_report(self):
        payload, markdown = self.run_pipeline(
            {"side_effect": requests.ConnectionError()}
        )

        self.assertEqual(payload["ai_analysis"]["status"], "unavailable")
        self.assertEqual(payload["report_validation"]["status"], "pass")
        self.assertIn("AI error: ConnectionError", markdown)


if __name__ == "__main__":
    unittest.main()
