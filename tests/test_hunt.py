import json
from pathlib import Path

from soc_triage.hunt import hunt, load_rules, normalise, to_markdown

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "endpoint_events.jsonl"


def test_bundled_rules_load():
    rules = load_rules()
    assert len(rules) >= 10
    assert all("detection" in r and "title" in r for r in rules)


def test_security_log_fields_are_mapped_to_sysmon_names():
    event = normalise({"EventID": "4688", "EventData": {"NewProcessName": "C:\\x\\a.exe", "CommandLine": "a"}})
    assert event["Image"] == "C:\\x\\a.exe" and event["EventID"] == 4688


def test_attack_chain_is_reconstructed():
    result = hunt(SAMPLE.read_text().splitlines(), load_rules())
    techniques = set(result.techniques())
    assert {"T1566.001", "T1059.001", "T1105", "T1053.005", "T1003.001", "T1558.003", "T1003.006",
            "T1562.001", "T1490"} <= techniques
    assert [h.time for h in result.hits] == sorted(h.time for h in result.hits)


def test_benign_events_do_not_fire():
    benign = [line for line in SAMPLE.read_text().splitlines()
              if json.loads(line)["Computer"] == "IT-ADM-01" or "DC02$" in line or "FS01$" in line]
    assert len(benign) == 3
    assert hunt(benign, load_rules()).hits == []


def test_rules_only_run_on_matching_log_sources():
    # a Security 4769 event must not be tested against process-creation rules and vice versa
    line = json.dumps({"EventID": 4769, "Channel": "Security",
                       "EventData": {"ServiceName": "svc", "TicketEncryptionType": "0x17", "Status": "0x0",
                                     "CommandLine": "powershell -enc AAAA"}})
    titles = {h.rule for h in hunt([line], load_rules()).hits}
    assert titles == {"Kerberoasting - Service Ticket Requested With RC4 Encryption"}


def test_markdown_summary():
    md = to_markdown(hunt(SAMPLE.read_text().splitlines(), load_rules()))
    assert "**9 detections**" in md and "highest severity critical" in md
