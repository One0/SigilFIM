"""End-to-end integration tests for the SigilFIM CLI (keygen -> init -> check)."""

from pathlib import Path

from typer.testing import CliRunner

from sigilfim.cli import app

runner = CliRunner()


def test_cli_full_lifecycle_clean_drift_and_tamper(tmp_path: Path) -> None:
    target_dir = tmp_path / "monitored"
    target_dir.mkdir()
    app_file = target_dir / "service.py"
    app_file.write_text("print('v1')", encoding="utf-8")

    priv_key = tmp_path / "private.pem"
    pub_key = tmp_path / "public.pem"
    baseline_file = tmp_path / "baseline.json"

    # 1. Generate Ed25519 keypair
    res_keygen = runner.invoke(
        app, ["keygen", "--private", str(priv_key), "--public", str(pub_key)]
    )
    assert res_keygen.exit_code == 0, res_keygen.output

    # 2. Initialize signed baseline
    res_init = runner.invoke(
        app,
        [
            "init",
            str(target_dir),
            "--key",
            str(priv_key),
            "--output",
            str(baseline_file),
        ],
    )
    assert res_init.exit_code == 0, res_init.output
    assert baseline_file.exists()
    assert Path(f"{baseline_file}.sig").exists()

    # 3. Check clean state -> Exit 0
    res_clean = runner.invoke(
        app,
        [
            "check",
            str(target_dir),
            "--baseline",
            str(baseline_file),
            "--pubkey",
            str(pub_key),
        ],
    )
    assert res_clean.exit_code == 0, res_clean.output
    assert "INTEGRITY VERIFIED" in res_clean.output

    # 4. Attacker modifies monitored file -> Exit 1 (DRIFT)
    app_file.write_text("print('backdoor')", encoding="utf-8")
    res_drift = runner.invoke(
        app,
        [
            "check",
            str(target_dir),
            "--baseline",
            str(baseline_file),
            "--pubkey",
            str(pub_key),
        ],
    )
    assert res_drift.exit_code == 1, res_drift.output
    assert "MODIFIED" in res_drift.output

    # 5. Attacker ALSO tampers with baseline.json to hide the attack -> Exit 2
    original_json = baseline_file.read_text(encoding="utf-8")
    baseline_file.write_text(
        original_json.replace("service.py", "service.py "), encoding="utf-8"
    )
    res_tamper = runner.invoke(
        app,
        [
            "check",
            str(target_dir),
            "--baseline",
            str(baseline_file),
            "--pubkey",
            str(pub_key),
        ],
    )
    assert res_tamper.exit_code == 2, res_tamper.output
    assert "BASELINE TAMPERED" in res_tamper.output


def test_cli_check_json_and_html_report_export(tmp_path: Path) -> None:
    target_dir = tmp_path / "monitored"
    target_dir.mkdir()
    (target_dir / "config.ini").write_text("k=1", encoding="utf-8")

    priv_key = tmp_path / "private.pem"
    pub_key = tmp_path / "public.pem"
    baseline_file = tmp_path / "baseline.json"
    json_out = tmp_path / "report.json"
    html_out = tmp_path / "report.html"

    runner.invoke(app, ["keygen", "-k", str(priv_key), "-p", str(pub_key)])
    runner.invoke(
        app, ["init", str(target_dir), "-k", str(priv_key), "-o", str(baseline_file)]
    )

    res_json = runner.invoke(
        app,
        [
            "check",
            str(target_dir),
            "-b",
            str(baseline_file),
            "-p",
            str(pub_key),
            "--format",
            "json",
            "--report-out",
            str(json_out),
        ],
    )
    assert res_json.exit_code == 0, res_json.output
    assert json_out.exists()

    res_html = runner.invoke(
        app,
        [
            "check",
            str(target_dir),
            "-b",
            str(baseline_file),
            "-p",
            str(pub_key),
            "--format",
            "html",
            "--report-out",
            str(html_out),
        ],
    )
    assert res_html.exit_code == 0, res_html.output
    assert html_out.exists()
    assert "CLEAN (Exit 0)" in html_out.read_text(encoding="utf-8")
