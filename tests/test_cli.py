from pathlib import Path

from soc_triage.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_ioc_json(capsys):
    assert main(["ioc", str(SAMPLES / "phishing_report.txt"), "--format", "json"]) == 0
    assert '"cve"' in capsys.readouterr().out


def test_authlog_exit_code_signals_findings():
    assert main(["authlog", str(SAMPLES / "auth.log")]) == 1


def test_timeline_only_suspicious(capsys):
    main(["timeline", str(SAMPLES / "security_events.jsonl"), "--only-suspicious"])
    out = capsys.readouterr().out
    assert "process created" not in out and "service installed" in out
