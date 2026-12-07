"""Unit tests for FSI TLS Cert Sentinel."""

from datetime import datetime, timezone
import json
from pathlib import Path
import unittest

from tls_sentinel.auditor import audit_inventory, summarize_pqc_readiness
from tls_sentinel.cli import format_sarif

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


class TestTlsAuditor(unittest.TestCase):
    def test_sample_inventory_flags_legacy_endpoint_only(self) -> None:
        now = datetime(2026, 11, 26, tzinfo=timezone.utc)
        data = json.loads((EXAMPLES_DIR / "sample_inventory.json").read_text(encoding="utf-8"))
        findings = audit_inventory(data["endpoints"], now=now, warn_days=30)

        by_endpoint = {}
        for f in findings:
            by_endpoint.setdefault(f.endpoint, set()).add(f.rule_id)

        self.assertNotIn("api.corebanking.example:443", by_endpoint)
        self.assertEqual(
            by_endpoint["legacy-swift-gw.example:443"],
            {"TLS-EXP-002", "TLS-PROTO-001", "TLS-KEY-001", "TLS-SIG-001", "TLS-PQC-001"},
        )


    def test_sarif_formatter_valid_schema(self) -> None:
        now = datetime(2026, 11, 26, tzinfo=timezone.utc)
        data = json.loads((EXAMPLES_DIR / "sample_inventory.json").read_text(encoding="utf-8"))
        findings = audit_inventory(data["endpoints"], now=now)
        sarif = json.loads(format_sarif(findings))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))


    def test_pqc_readiness_summary(self) -> None:
        data = json.loads((EXAMPLES_DIR / "sample_inventory.json").read_text(encoding="utf-8"))
        summary = summarize_pqc_readiness(data["endpoints"])
        self.assertEqual(summary["total_endpoints"], 2)
        self.assertEqual(summary["pqc_ready"], 1)
        self.assertEqual(summary["readiness_percent"], 50.0)


    def test_self_signed_cert_is_flagged(self) -> None:
        now = datetime(2026, 11, 26, tzinfo=timezone.utc)
        endpoints = [
            {
                "endpoint": "internal-test.bank.example:443",
                "not_after": "2027-06-01T00:00:00Z",
                "protocols": ["TLS 1.3"],
                "key_type": "ECDSA",
                "key_bits": 256,
                "signature_algorithm": "ecdsa-with-SHA256",
                "key_exchange": ["X25519MLKEM768"],
                "self_signed": True,
            }
        ]
        findings = audit_inventory(endpoints, now=now)
        self.assertEqual([f.rule_id for f in findings], ["TLS-ISSUER-001"])


    def test_strict_tls13_flags_tls12_only(self) -> None:
        now = datetime(2026, 11, 26, tzinfo=timezone.utc)
        endpoints = [
            {
                "endpoint": "tls12.bank.example:443",
                "not_after": "2027-06-01T00:00:00Z",
                "protocols": ["TLS 1.2"],
                "key_type": "RSA",
                "key_bits": 2048,
                "signature_algorithm": "sha256WithRSAEncryption",
                "key_exchange": ["X25519MLKEM768"],
            }
        ]
        findings = audit_inventory(endpoints, now=now, strict_tls13=True)
        self.assertEqual([f.rule_id for f in findings], ["TLS-PROTO-002"])


if __name__ == "__main__":
    unittest.main()
