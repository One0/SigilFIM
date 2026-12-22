"""Unit and security tests for SigilFIM JSON and HTML reporters."""

import json

from sigilfim.models import ChangeType, CheckReport, FileRecord, Finding
from sigilfim.reporters import render_html_report, render_json_report

HASH_A = "a" * 64
HASH_B = "b" * 64


def _sample_report(path: str = "bin/service.py") -> CheckReport:
    return CheckReport(
        root_path="/opt/demo",
        baseline_path="/opt/demo/baseline.json",
        public_key_fingerprint="SHA256:0123456789abcdef",
        total_files_scanned=3,
        findings=[
            Finding(
                path=path,
                change_type=ChangeType.MODIFIED,
                expected=FileRecord(sha256=HASH_A, size_bytes=10, mode="0o755"),
                actual=FileRecord(sha256=HASH_B, size_bytes=14, mode="0o755"),
            )
        ],
    )


def test_render_json_report_is_valid_json() -> None:
    report = _sample_report()
    rendered = render_json_report(report)
    parsed = json.loads(rendered)
    assert parsed["root_path"] == "/opt/demo"
    assert len(parsed["findings"]) == 1
    assert parsed["findings"][0]["change_type"] == "MODIFIED"


def test_render_html_report_contains_report_data() -> None:
    report = _sample_report()
    html_out = render_html_report(report)
    assert "<!DOCTYPE html>" in html_out
    assert "SigilFIM Integrity Audit Report" in html_out
    assert "DRIFT DETECTED (Exit 1)" in html_out
    assert "SHA256:0123456789abcdef" in html_out


def test_render_html_report_escapes_script_tags_for_xss_safety() -> None:
    """Malicious filenames containing </script> must be escaped safely."""
    evil_path = "evil</script><script>alert(1)</script>.txt"
    report = _sample_report(path=evil_path)
    html_out = render_html_report(report)
    assert "</script><script>alert(1)" not in html_out
    assert "\u003c/script\u003e" in html_out
