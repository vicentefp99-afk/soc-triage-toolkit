from pathlib import Path

from soc_triage.timeline import build, to_csv, to_markdown

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "security_events.jsonl"


def test_timeline_is_sorted_and_ignores_unknown_ids():
    rows = build(SAMPLE.read_text().splitlines())
    assert [r.time for r in rows] == sorted(r.time for r in rows)
    assert 5156 not in {r.event_id for r in rows}


def test_attacker_actions_are_flagged():
    rows = build(SAMPLE.read_text().splitlines())
    flagged = {r.event_id for r in rows if r.suspicious}
    assert {4720, 4732, 7045, 1102}.issubset(flagged)
    rdp = [r for r in rows if r.event_id == 4624 and "remote desktop" in r.detail]
    assert rdp and rdp[0].suspicious
    service_logon = [r for r in rows if r.event_id == 4624 and "type=service" in r.detail]
    assert service_logon and not service_logon[0].suspicious


def test_exports():
    rows = build(SAMPLE.read_text().splitlines())
    assert to_csv(rows).splitlines()[0] == "time,host,event_id,description,detail,suspicious"
    assert "security audit log cleared" in to_markdown(rows)
