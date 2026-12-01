from pathlib import Path

from soc_triage.authlog import analyse, parse

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "auth.log"


def test_parse_counts_only_sshd_auth_events():
    events = parse(SAMPLE.read_text().splitlines())
    assert len(events) == 10
    assert {e.kind for e in events} == {"failed", "accepted"}


def test_detects_brute_force_and_success_after_failures():
    findings = analyse(parse(SAMPLE.read_text().splitlines()), threshold=5, window=300)
    kinds = {(f.kind, f.ip) for f in findings}
    assert ("brute_force", "198.51.100.66") in kinds
    assert ("success_after_failures", "203.0.113.45") in kinds
    # the most dangerous finding comes first
    assert findings[0].kind == "success_after_failures"


def test_slow_attempts_outside_the_window_are_not_brute_force():
    lines = [f"Nov 30 0{h}:00:00 web01 sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2"
             for h in range(6)]
    assert analyse(parse(lines), threshold=5, window=300) == []


def test_legitimate_key_login_is_not_flagged():
    line = "Nov 30 08:30:12 web01 sshd[3301]: Accepted publickey for deploy from 192.0.2.10 port 40022 ssh2"
    assert analyse(parse([line])) == []
