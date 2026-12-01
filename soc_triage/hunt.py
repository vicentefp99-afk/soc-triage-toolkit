"""Hunt through exported endpoint logs with Sigma rules and summarise what ATT&CK techniques fired.

Input: JSON lines from Sysmon (event 1), Windows Security (4688, 4662, 4769, ...) or System (7045),
with fields either at the top level or under ``EventData``. Field names from the Security log are
mapped to the Sysmon names the rules use (NewProcessName -> Image, ParentProcessName -> ParentImage).
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .sigma import matches

BUNDLED_RULES = Path(__file__).resolve().parent / "rules"
_FIELD_MAP = {"NewProcessName": "Image", "ParentProcessName": "ParentImage", "ProcessCommandLine": "CommandLine"}
_PROCESS_EVENTS = {1, 4688}
_LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


@dataclass
class Hit:
    time: str
    host: str
    rule: str
    level: str
    techniques: list[str]
    evidence: str


@dataclass
class HuntResult:
    events: int
    rules: int
    hits: list[Hit] = field(default_factory=list)

    def techniques(self) -> Counter:
        return Counter(t for h in self.hits for t in h.techniques)

    def by_host(self) -> dict[str, list[Hit]]:
        out = defaultdict(list)
        for h in self.hits:
            out[h.host].append(h)
        return dict(out)


def load_rules(directory: Path = BUNDLED_RULES) -> list[dict]:
    rules = []
    for path in sorted(Path(directory).rglob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(rule, dict) and "detection" in rule:
            rules.append(rule)
    return rules


def normalise(raw: dict) -> dict:
    event = {k: v for k, v in raw.items() if k != "EventData"}
    event.update(raw.get("EventData") or {})
    for old, new in _FIELD_MAP.items():
        if old in event and new not in event:
            event[new] = event[old]
    if "Id" in event and "EventID" not in event:
        event["EventID"] = event["Id"]
    if "EventID" in event:
        event["EventID"] = int(event["EventID"])
    event.setdefault("Computer", event.get("MachineName", "?"))
    return event


def applies(rule: dict, event: dict) -> bool:
    """Only test a rule against the kind of event its logsource describes."""
    src = rule.get("logsource", {})
    if src.get("category") == "process_creation":
        return event.get("EventID") in _PROCESS_EVENTS or ("Image" in event and "CommandLine" in event)
    if src.get("service") == "security":
        return 4000 <= event.get("EventID", 0) < 5000 or event.get("Channel") == "Security"
    if src.get("service") == "system":
        return event.get("EventID") in (7045, 7036, 7040) or event.get("Channel") == "System"
    return True


def techniques_of(rule: dict) -> list[str]:
    return [t.split(".", 1)[1].upper() for t in rule.get("tags", []) if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]


def evidence_of(event: dict) -> str:
    for key in ("CommandLine", "ImagePath", "Properties", "ServiceName"):
        if event.get(key):
            text = str(event[key])
            return text if len(text) <= 140 else text[:137] + "..."
    return json.dumps(event, ensure_ascii=False)[:140]


def hunt(lines, rules: list[dict]) -> HuntResult:
    result = HuntResult(events=0, rules=len(rules))
    for line in lines:
        if not line.strip():
            continue
        event = normalise(json.loads(line))
        result.events += 1
        for rule in rules:
            if applies(rule, event) and matches(rule, event):
                result.hits.append(Hit(str(event.get("TimeCreated", event.get("UtcTime", "?"))), event["Computer"],
                                       rule["title"], rule.get("level", "medium"), techniques_of(rule), evidence_of(event)))
    result.hits.sort(key=lambda h: h.time)
    return result


def to_markdown(result: HuntResult) -> str:
    lines = [f"**{len(result.hits)} detections** in {result.events} events ({result.rules} rules)", ""]
    if not result.hits:
        return "\n".join(lines)
    lines += ["| Time | Host | Level | Detection | ATT&CK | Evidence |", "| --- | --- | --- | --- | --- | --- |"]
    for h in result.hits:
        evidence = h.evidence.replace("|", "\\|")
        lines.append(f"| {h.time} | {h.host} | {h.level} | {h.rule} | {', '.join(h.techniques)} | `{evidence}` |")
    lines += ["", "**Techniques observed:** " + ", ".join(f"{t} ×{n}" for t, n in result.techniques().most_common())]
    for host, hits in result.by_host().items():
        worst = min(hits, key=lambda h: _LEVEL_ORDER.get(h.level, 9)).level
        lines.append(f"**{host}:** {len(hits)} detections, highest severity {worst}")
    return "\n".join(lines)
