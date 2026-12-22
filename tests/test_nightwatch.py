import hashlib
import json
import tempfile
import unittest
import requests
from unittest.mock import Mock, patch

from ai_analysis import validate_ai_analysis
from collector import fetch_public_metadata
from nightwatch import interactive_menu
from reporting import (
    validate_evidence_integrity,
    correlate_evidence,
    validate_findings,
    calculate_risk_score,
    generate_executive_summary,
    compare_historical_reports,
    validate_report_payload,
    write_reports,
)
from scope import normalize_hostname, validate_scope


class NightwatchRegressionTests(unittest.TestCase):

    def make_evidence(self, evidence_id, body="test evidence", **extra):
        item = {
            "evidence_id": evidence_id,
            "url": f"https://example.invalid/{evidence_id}",
            "status_code": 200,
            "body_excerpt": body,
            "body_excerpt_sha256": hashlib.sha256(
                body.encode("utf-8")
            ).hexdigest(),
            "response_headers": {}
        }
        item.update(extra)
        return item

    def scope_config(self, **overrides):
        config = {
            "target": ["sandbox.affirm.com"],
            "excluded": ["affirm.com", "www.affirm.com", "*.affirm.com"],
            "mode": "passive",
            "permissions": {
                "brute_force": False,
                "destructive_tests": False,
                "account_takeover": False,
                "data_extraction": False,
                "dos": False,
                "automatic_submission": False,
            },
            "tool_permissions": {
                "httpx": False,
                "nmap": False,
                "nuclei": False,
                "burp": False,
                "ffuf": False,
            },
        }
        config.update(overrides)
        return config

    def test_exact_approved_host_allowed_with_wildcard_overlap(self):
        host = validate_scope("affirm", self.scope_config())
        self.assertEqual(host, "sandbox.affirm.com")

    def test_http_scheme_rejected(self):
        config = self.scope_config(target=["http://sandbox.affirm.com"])
        with self.assertRaises(SystemExit):
            validate_scope("affirm", config)

    def test_malformed_port_rejected_cleanly(self):
        config = self.scope_config(target=["sandbox.affirm.com:invalid"])
        with self.assertRaisesRegex(SystemExit, "malformed target URL"):
            validate_scope("affirm", config)

    def test_explicit_port_rejected(self):
        config = self.scope_config(target=["https://sandbox.affirm.com:443"])
        with self.assertRaises(SystemExit):
            validate_scope("affirm", config)

    def test_target_path_rejected(self):
        config = self.scope_config(target=["https://sandbox.affirm.com/login"])
        with self.assertRaises(SystemExit):
            validate_scope("affirm", config)

    def test_unapproved_sibling_host_rejected(self):
        config = self.scope_config(target=["api.affirm.com"])
        with self.assertRaises(SystemExit):
            validate_scope("affirm", config)

    def test_non_passive_mode_rejected(self):
        config = self.scope_config(mode="active")
        with self.assertRaises(SystemExit):
            validate_scope("affirm", config)

    def test_non_dictionary_scope_rejected(self):
        with self.assertRaisesRegex(SystemExit, "invalid scope configuration"):
            validate_scope("affirm", None)

    def test_invalid_program_type_rejected(self):
        with self.assertRaisesRegex(SystemExit, "invalid program name"):
            validate_scope(None, self.scope_config())

    def test_target_non_list_rejected(self):
        config = self.scope_config(target="sandbox.affirm.com")
        with self.assertRaises(SystemExit):
            validate_scope("affirm", config)

    def test_excluded_non_list_rejected(self):
        config = self.scope_config(excluded=None)
        with self.assertRaisesRegex(SystemExit, "excluded must be a list"):
            validate_scope("affirm", config)

    def test_invalid_excluded_entry_rejected(self):
        config = self.scope_config(excluded=["affirm.com", None])
        with self.assertRaisesRegex(SystemExit, "invalid excluded entry"):
            validate_scope("affirm", config)

    def test_permissions_non_dictionary_rejected(self):
        config = self.scope_config(permissions=None)
        with self.assertRaisesRegex(SystemExit, "invalid permissions format"):
            validate_scope("affirm", config)

    def test_tool_permissions_non_dictionary_rejected(self):
        config = self.scope_config(tool_permissions=None)
        with self.assertRaisesRegex(SystemExit, "invalid tool_permissions format"):
            validate_scope("affirm", config)

    def test_unknown_tool_rejected(self):
        config = self.scope_config(
            tool_permissions={"unknown_tool": False}
        )
        with self.assertRaisesRegex(SystemExit, "unknown tools"):
            validate_scope("affirm", config)

    def test_non_boolean_tool_permission_rejected(self):
        config = self.scope_config(
            tool_permissions={"nmap": 0}
        )
        with self.assertRaisesRegex(SystemExit, "cannot enable tools"):
            validate_scope("affirm", config)

    def test_enabled_external_tool_rejected(self):
        config = self.scope_config(
            tool_permissions={
                "nmap": True,
                "httpx": False,
                "nuclei": False,
                "burp": False,
                "ffuf": False,
            }
        )
        with self.assertRaises(SystemExit):
            validate_scope("affirm", config)

    def test_invalid_metadata_limits_rejected_before_network(self):
        invalid_limits = [
            {"delay_seconds": float("nan")},
            {"delay_seconds": float("inf")},
            {"timeout_seconds": "invalid"},
            {"max_requests": None},
            {"max_requests": True},
            {"max_requests": 2.5},
            {"timeout_seconds": 5.5},
            {"delay_seconds": "3"},
            {"delay_seconds": None},
        ]

        for limits in invalid_limits:
            with self.subTest(limits=limits):
                with patch("collector.requests.Session") as session:
                    with self.assertRaises(SystemExit):
                        fetch_public_metadata(
                            "sandbox.affirm.com",
                            {"limits": limits}
                        )
                    session.assert_not_called()

    def test_metadata_limits_must_be_dictionary(self):
        with patch("collector.requests.Session") as session:
            with self.assertRaisesRegex(SystemExit, "limits must be a dictionary"):
                fetch_public_metadata(
                    "sandbox.affirm.com",
                    {"limits": None}
                )
            session.assert_not_called()

    def test_metadata_request_disables_redirects_and_closes_resources(self):
        response = Mock()
        response.status_code = 200
        response.headers = {
            "Content-Type": "text/plain",
            "Server": "test-server",
        }
        response.iter_content.return_value = [b"robots content"]

        session = Mock()
        session.headers = {}
        session.get.return_value = response

        with patch("collector.requests.Session", return_value=session):
            with patch("collector.time.sleep"):
                results = fetch_public_metadata(
                    "sandbox.affirm.com",
                    {"limits": {"max_requests": 1}}
                )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["status_code"], 200)
        self.assertFalse(results[0]["redirects_followed"])

        session.get.assert_called_once()
        self.assertFalse(session.get.call_args.kwargs["allow_redirects"])
        self.assertTrue(session.get.call_args.kwargs["stream"])
        response.close.assert_called_once()
        session.close.assert_called_once()

    def test_metadata_deadline_expired_before_request(self):
        session = Mock()
        session.headers = {}

        with patch("collector.requests.Session", return_value=session):
            with patch("collector.time.monotonic", side_effect=[0.0, 2.0]):
                results = fetch_public_metadata(
                    "sandbox.affirm.com",
                    {"limits": {"max_requests": 2, "budget_seconds": 1}}
                )

        self.assertEqual(results, [])
        session.get.assert_not_called()
        session.close.assert_called_once()

    def test_metadata_deadline_stops_response_stream(self):
        response = Mock()
        response.status_code = 200
        response.headers = {}
        response.iter_content.return_value = [b"first chunk", b"second chunk"]

        session = Mock()
        session.headers = {}
        session.get.return_value = response

        clock = [0.0, 0.0, 0.0, 2.0, 2.0]
        with patch("collector.requests.Session", return_value=session):
            with patch("collector.time.monotonic", side_effect=clock):
                results = fetch_public_metadata(
                    "sandbox.affirm.com",
                    {"limits": {"max_requests": 1, "budget_seconds": 1}}
                )

        self.assertEqual(len(results), 1)
        self.assertTrue(results[0]["runtime_budget_exhausted"])
        self.assertEqual(results[0]["body_excerpt"], "")
        response.close.assert_called_once()
        session.close.assert_called_once()

    def test_metadata_response_closed_after_read_error(self):
        response = Mock()
        response.status_code = 200
        response.headers = {}
        response.iter_content.side_effect = requests_error = (
            __import__("requests").RequestException("synthetic failure")
        )

        session = Mock()
        session.headers = {}
        session.get.return_value = response

        with patch("collector.requests.Session", return_value=session):
            results = fetch_public_metadata(
                "sandbox.affirm.com",
                {"limits": {"max_requests": 1}}
            )

        self.assertEqual(results[0]["error"], "RequestException")
        response.close.assert_called_once()
        session.close.assert_called_once()

    def test_session_closed_when_response_close_raises(self):
        response = Mock()
        response.status_code = 200
        response.headers = {}
        response.iter_content.return_value = [b"safe content"]
        response.close.side_effect = RuntimeError("close failure")

        session = Mock()
        session.headers = {}
        session.get.return_value = response

        with patch("collector.requests.Session", return_value=session):
            with self.assertRaisesRegex(RuntimeError, "close failure"):
                fetch_public_metadata(
                    "sandbox.affirm.com",
                    {"limits": {"max_requests": 1}}
                )

        session.close.assert_called_once()

    def test_unexpected_read_error_still_closes_resources(self):
        response = Mock()
        response.status_code = 200
        response.headers = {}
        response.iter_content.side_effect = RuntimeError("unexpected read failure")

        session = Mock()
        session.headers = {}
        session.get.return_value = response

        with patch("collector.requests.Session", return_value=session):
            with self.assertRaisesRegex(RuntimeError, "unexpected read failure"):
                fetch_public_metadata(
                    "sandbox.affirm.com",
                    {"limits": {"max_requests": 1}}
                )

        response.close.assert_called_once()
        session.close.assert_called_once()

    def test_metadata_body_excerpt_is_bounded(self):
        response = Mock()
        response.status_code = 200
        response.headers = {}
        consumed_chunks = []

        def bounded_chunks(chunk_size):
            self.assertEqual(chunk_size, 3000)
            for chunk in (b"A" * 3000, b"B" * 2000):
                consumed_chunks.append(len(chunk))
                yield chunk

        response.iter_content.side_effect = bounded_chunks

        session = Mock()
        session.headers = {}
        session.get.return_value = response

        with patch("collector.requests.Session", return_value=session):
            results = fetch_public_metadata(
                "sandbox.affirm.com",
                {"limits": {"max_requests": 1}}
            )

        self.assertEqual(len(results[0]["body_excerpt"]), 3000)
        self.assertEqual(results[0]["body_excerpt_characters"], 3000)
        self.assertEqual(consumed_chunks, [3000])
        response.close.assert_called_once()
        session.close.assert_called_once()

    def test_valid_evidence_hash(self):
        result = validate_evidence_integrity([
            self.make_evidence("E001")
        ])
        self.assertEqual(result["summary"]["valid"], 1)
        self.assertEqual(result["observations"][0]["integrity"], "valid")

    def test_tampered_evidence(self):
        item = self.make_evidence("E001")
        item["body_excerpt"] = "tampered content"

        result = validate_evidence_integrity([item])
        self.assertEqual(result["summary"]["mismatch"], 1)
        self.assertEqual(result["observations"][0]["integrity"], "mismatch")

    def test_missing_evidence_hash(self):
        result = validate_evidence_integrity([{
            "evidence_id": "E001",
            "body_excerpt": "test"
        }])
        self.assertEqual(result["summary"]["unavailable"], 1)

    def test_missing_evidence_id_is_unavailable(self):
        result = validate_evidence_integrity([
            self.make_evidence(None)
        ])
        self.assertEqual(result["summary"]["unavailable"], 1)
        self.assertEqual(result["observations"][0]["integrity"], "unavailable")

    def test_duplicate_evidence_ids_are_unavailable(self):
        results = [
            self.make_evidence("E001", "first record"),
            self.make_evidence("E001", "second record"),
        ]
        result = validate_evidence_integrity(results)

        self.assertEqual(result["summary"]["unavailable"], 2)
        self.assertEqual(result["summary"]["valid"], 0)
        self.assertTrue(all(
            item["integrity"] == "unavailable"
            for item in result["observations"]
        ))

    def test_duplicate_evidence_ids_are_not_correlated(self):
        results = [
            self.make_evidence("E001", "first record", status_code=200),
            self.make_evidence("E001", "second record", status_code=200),
        ]
        integrity = validate_evidence_integrity(results)
        correlation = correlate_evidence(results, integrity)

        self.assertEqual(correlation["summary"]["pairs_reviewed"], 0)
        self.assertEqual(
            correlation["summary"]["pairs_skipped_incomplete_or_untrusted"],
            1,
        )
        self.assertEqual(correlation["correlations"], [])

    def test_ai_claim_with_duplicate_evidence_id_is_unverified(self):
        results = [
            {"evidence_id": "E001", "status_code": 200},
            {"evidence_id": "E001", "status_code": 200},
        ]
        analysis = {
            "observations": [{
                "claim": "HTTP 200 observed",
                "evidence_ids": ["E001"],
            }]
        }
        result = validate_ai_analysis(analysis, results)

        self.assertEqual(
            result["observations"][0]["verification"], "unverified"
        )
        self.assertIn("duplicated", result["observations"][0]["reason"])

    def test_duplicate_evidence(self):
        results = [
            self.make_evidence("E001", "same content"),
            self.make_evidence("E002", "same content")
        ]
        result = validate_evidence_integrity(results)

        self.assertEqual(result["summary"]["duplicates"], 1)
        self.assertEqual(
            result["observations"][1]["duplicate_of"], "E001"
        )

    def test_unknown_ai_evidence_reference(self):
        results = [{"evidence_id": "E001", "status_code": 200}]
        analysis = {
            "observations": [{
                "claim": "HTTP 200 observed",
                "evidence_ids": ["E999"]
            }]
        }
        result = validate_ai_analysis(analysis, results)
        self.assertEqual(
            result["observations"][0]["verification"], "unverified"
        )

    def test_false_http_status_claim(self):
        results = [{"evidence_id": "E001", "status_code": 200}]
        analysis = {
            "observations": [{
                "claim": "HTTP 403 observed",
                "evidence_ids": ["E001"]
            }]
        }
        result = validate_ai_analysis(analysis, results)
        self.assertEqual(
            result["observations"][0]["verification"], "unverified"
        )

    def test_partial_ai_evidence_is_unverified(self):
        partial_markers = (
            {"collection_complete": False},
            {"collection_status": "partial_runtime_budget"},
            {"runtime_budget_exhausted": True},
        )

        for marker in partial_markers:
            with self.subTest(marker=marker):
                results = [{
                    "evidence_id": "E001",
                    "status_code": 200,
                    **marker,
                }]
                analysis = {
                    "observations": [{
                        "claim": "HTTP 200 observed",
                        "evidence_ids": ["E001"],
                    }]
                }
                result = validate_ai_analysis(analysis, results)
                self.assertEqual(
                    result["observations"][0]["verification"],
                    "unverified",
                )

    def test_valid_ai_claim_requires_manual_review(self):
        results = [{"evidence_id": "E001", "status_code": 200}]
        analysis = {
            "observations": [{
                "claim": "HTTP 200 observed",
                "evidence_ids": ["E001"]
            }]
        }
        result = validate_ai_analysis(analysis, results)
        self.assertEqual(
            result["observations"][0]["verification"],
            "requires_manual_review"
        )

    def test_403_not_confirmed_finding(self):
        result = validate_findings([
            {"evidence_id": "E001", "status_code": 403}
        ])
        self.assertEqual(
            result["observations"][0]["classification"], "access_denied"
        )
        self.assertEqual(result["summary"]["confirmed"], 0)
        self.assertEqual(result["findings"], [])

    def test_partial_collection_is_incomplete_finding(self):
        for partial_fields in (
            {"collection_complete": False},
            {"collection_status": "partial_runtime_budget"},
            {"runtime_budget_exhausted": True},
        ):
            with self.subTest(partial_fields=partial_fields):
                result = validate_findings([{
                    "evidence_id": "E001",
                    "status_code": 200,
                    **partial_fields,
                }])
                self.assertEqual(
                    result["observations"][0]["classification"],
                    "incomplete",
                )
                self.assertEqual(result["findings"], [])
                self.assertEqual(result["summary"]["confirmed"], 0)

    def test_security_header_difference(self):
        results = [
            self.make_evidence(
                "E001",
                **{"response_headers": {"X-Frame-Options": "DENY"}}
            ),
            self.make_evidence(
                "E002",
                **{"response_headers": {"X-Frame-Options": "SAMEORIGIN"}}
            )
        ]
        integrity = validate_evidence_integrity(results)
        result = correlate_evidence(results, integrity)

        self.assertEqual(result["summary"]["pairs_reviewed"], 1)
        self.assertEqual(result["summary"]["correlations_flagged"], 1)
        self.assertEqual(
            result["correlations"][0]["priority"], "medium"
        )

    def test_clean_risk_score(self):
        results = []
        integrity = validate_evidence_integrity(results)
        correlation = correlate_evidence(results, integrity)
        result = calculate_risk_score(results, integrity, correlation)

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "informational")

    def test_integrity_mismatch_risk_score(self):
        item = self.make_evidence("E001")
        item["body_excerpt"] = "changed"

        integrity = validate_evidence_integrity([item])
        correlation = correlate_evidence([item], integrity)
        result = calculate_risk_score([item], integrity, correlation)

        self.assertEqual(result["risk_score"], 30)
        self.assertEqual(result["risk_level"], "medium")

    def test_partial_evidence_does_not_inflate_risk_score(self):
        item = self.make_evidence("E001")
        item["collection_complete"] = False

        integrity = validate_evidence_integrity([item])
        correlation = correlate_evidence([item], integrity)
        result = calculate_risk_score([item], integrity, correlation)

        self.assertEqual(integrity["summary"]["partial"], 1)
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "informational")

    def test_executive_summary_discloses_partial_evidence(self):
        payload = {
            "risk_assessment": {
                "risk_score": 0,
                "risk_level": "informational",
                "reasons": []
            },
            "results": [{"evidence_id": "E001"}],
            "validation": {"summary": {"confirmed": 0}},
            "evidence_integrity": {
                "summary": {
                    "valid": 0,
                    "mismatch": 0,
                    "unavailable": 0,
                    "partial": 1,
                    "duplicates": 0
                }
            },
            "evidence_correlation": {
                "summary": {"correlations_flagged": 0}
            },
            "ai_claim_validation": {}
        }

        result = generate_executive_summary(payload)
        self.assertEqual(result["integrity_partial"], 1)
        self.assertTrue(any(
            "incomplete collection" in item
            for item in result["limitations"]
        ))

    def test_executive_summary(self):
        payload = {
            "risk_assessment": {
                "risk_score": 0,
                "risk_level": "informational",
                "reasons": []
            },
            "results": [],
            "validation": {"summary": {"confirmed": 0}},
            "evidence_integrity": {
                "summary": {
                    "valid": 0,
                    "mismatch": 0,
                    "unavailable": 0,
                    "duplicates": 0
                }
            },
            "evidence_correlation": {
                "summary": {"correlations_flagged": 0}
            },
            "ai_claim_validation": {}
        }

        result = generate_executive_summary(payload)
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["evidence_count"], 0)
        self.assertEqual(result["confirmed_vulnerabilities"], 0)

    def test_historical_no_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            result = compare_historical_reports({
                "program": "Synthetic",
                "host": "example.invalid",
                "generated_utc": "2026-12-21T00:00:00Z",
                "results": []
            }, directory)

            self.assertIsInstance(result, dict)

    def test_report_validation(self):
        payload = {
            "program": "Test",
            "host": "example.invalid",
            "mode": "passive",
            "generated_utc": "2026-12-21T00:00:00Z",
            "request_count": 0,
            "results": [],
            "validation": {},
            "evidence_integrity": {},
            "evidence_correlation": {},
            "risk_assessment": {"risk_score": 0},
            "ai_analysis": {},
            "ai_claim_validation": {"claims": []},
            "historical_comparison": {},
            "executive_summary": {}
        }

        result = validate_report_payload(payload)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["errors"], [])

    def test_invalid_report_risk_score(self):
        payload = {
            "program": "Test",
            "host": "example.invalid",
            "mode": "passive",
            "generated_utc": "2026-12-21T00:00:00Z",
            "request_count": 0,
            "results": [],
            "validation": {},
            "evidence_integrity": {},
            "evidence_correlation": {},
            "risk_assessment": {"risk_score": 150},
            "ai_analysis": {},
            "ai_claim_validation": {"claims": []},
            "historical_comparison": {},
            "executive_summary": {}
        }

        result = validate_report_payload(payload)
        self.assertEqual(result["status"], "fail")


    def test_report_validation_warns_about_duplicate_evidence_ids(self):
        payload = {
            "program": "Test",
            "host": "example.invalid",
            "mode": "passive",
            "generated_utc": "2026-12-21T00:00:00Z",
            "request_count": 2,
            "results": [
                {"evidence_id": "E001"},
                {"evidence_id": "E001"},
            ],
            "validation": {},
            "evidence_integrity": {},
            "evidence_correlation": {},
            "risk_assessment": {"risk_score": 0},
            "ai_analysis": {},
            "ai_claim_validation": {
                "observations": [{
                    "claim": "Example claim",
                    "evidence_ids": ["E001"],
                }]
            },
            "historical_comparison": {},
            "executive_summary": {},
        }

        result = validate_report_payload(payload)

        self.assertEqual(result["status"], "pass")
        self.assertTrue(any(
            "Ambiguous evidence ID" in warning
            for warning in result["warnings"]
        ))
        self.assertTrue(any(
            "Ambiguous evidence reference" in warning
            for warning in result["warnings"]
        ))

    def test_write_reports_marks_duplicate_evidence_as_ambiguous(self):
        with tempfile.TemporaryDirectory() as directory:
            first = self.make_evidence("E001", "first response")
            second = self.make_evidence("E001", "second response")

            analysis = {
                "status": "available",
                "observations": [{
                    "claim": "HTTP 200 observed",
                    "evidence_ids": ["E001"],
                }],
                "cannot_conclude": [],
                "policy_checks": [],
            }

            with patch(
                "reporting.BASE",
                __import__("pathlib").Path(directory),
            ):
                json_path, _ = write_reports(
                    "Synthetic",
                    "example.invalid",
                    [first, second],
                    analysis,
                )

            payload = json.loads(
                json_path.read_text(encoding="utf-8")
            )

            details = payload["ai_claim_validation"][
                "observations"
            ][0]["evidence_details"]

            self.assertEqual(len(details), 1)
            self.assertEqual(details[0]["reference_status"], "ambiguous")
            self.assertIsNone(details[0]["url"])
            self.assertIsNone(details[0]["body_excerpt_sha256"])
            self.assertTrue(any(
                "Ambiguous evidence ID" in warning
                for warning in payload["report_validation"]["warnings"]
            ))

    def test_write_reports_includes_partial_evidence_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = self.make_evidence(
                "partial-001",
                collection_complete=False,
                collection_status="partial_runtime_budget",
                runtime_budget_exhausted=True,
            )

            analysis = {
                "status": "unavailable",
                "observations": [],
                "cannot_conclude": [],
                "policy_checks": [],
            }

            with patch("reporting.BASE", __import__("pathlib").Path(directory)):
                json_path, md_path = write_reports(
                    "Synthetic",
                    "example.invalid",
                    [evidence],
                    analysis,
                )

            payload = json.loads(json_path.read_text(encoding="utf-8"))
            markdown = md_path.read_text(encoding="utf-8")

            self.assertEqual(
                payload["executive_summary"]["integrity_partial"], 1
            )
            self.assertEqual(payload["report_validation"]["status"], "pass")

            self.assertIn("- Partial evidence collections: 1", markdown)
            self.assertIn("- Partial collections: 1", markdown)
            self.assertIn("incomplete collection", markdown)


    def test_normalize_hostname_from_url(self):
        self.assertEqual(
            normalize_hostname("https://example.com/"),
            "example.com"
        )

    def test_normalize_hostname_without_scheme(self):
        self.assertEqual(
            normalize_hostname("example.com"),
            "example.com"
        )

    def test_normalize_hostname_rejects_spaces(self):
        with self.assertRaises(ValueError):
            normalize_hostname("hello world")

    def test_normalize_hostname_rejects_port(self):
        with self.assertRaises(ValueError):
            normalize_hostname("https://example.com:8080")

    def test_normalize_hostname_rejects_wildcard(self):
        with self.assertRaises(ValueError):
            normalize_hostname("*.example.com")



    @patch("nightwatch.run_passive_pipeline")
    @patch("builtins.input", side_effect=[
        "1", "1", "sandbox.affirm.com",
        "I CONFIRM AUTHORIZATION"
    ])
    def test_menu_authorized_affirm_starts_pipeline(
        self, mock_input, mock_pipeline
    ):
        config = self.scope_config()
        with patch("nightwatch.load_config", return_value=config) as load:
            interactive_menu()

        load.assert_called_once_with()
        mock_pipeline.assert_called_once_with(
            "affirm", "sandbox.affirm.com", config
        )
        self.assertIs(mock_pipeline.call_args.args[2], config)

    @patch("nightwatch.run_passive_pipeline")
    @patch("builtins.input", side_effect=[
        "1", "1", "sandbox.affirm.com", "no"
    ])
    def test_menu_without_authorization_blocks_pipeline(
        self, mock_input, mock_pipeline
    ):
        interactive_menu()

        mock_pipeline.assert_not_called()

    @patch("nightwatch.run_passive_pipeline")
    @patch("builtins.input", side_effect=["1", "2"])
    def test_menu_aegean_remains_preview_only(
        self, mock_input, mock_pipeline
    ):
        interactive_menu()

        mock_pipeline.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
