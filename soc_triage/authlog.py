"""Detect SSH brute force and suspicious successful logins in Linux auth.log files.

Two findings are produced:

* ``brute_force``: a source IP with at least ``threshold`` failed logins inside ``window`` seconds;
* ``success_after_failures``: a successful login from an IP that had failed logins before it,
  the pattern that matters most because it may mean the attack worked.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime

_LINE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
_FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
_ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")


@dataclass
class Event:
    time: datetime
    host: str
    kind: str  # failed | accepted
    user: str
    ip: str


@dataclass
class Finding:
    kind: str
    ip: str
    first_seen: datetime
    last_seen: datetime
    attempts: int
    users: list[str] = field(default_factory=list)
    detail: str = ""


def parse(lines, year: int = 2026) -> list[Event]:
    """Parse sshd lines. auth.log has no year, so it is passed in."""
    events = []
    for line in lines:
        m = _LINE.match(line.strip())
        if not m:
            continue
        ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
        msg = m["msg"]
        if (hit := _FAILED.search(msg)):
            events.append(Event(ts, m["host"], "failed", hit["user"], hit["ip"]))
        elif (hit := _ACCEPTED.search(msg)):
            events.append(Event(ts, m["host"], "accepted", hit["user"], hit["ip"]))
        elif (hit := _INVALID.search(msg)) and "Failed" not in msg:
            continue  # "Invalid user" is always followed by a "Failed password" line
    return events


def analyse(events: list[Event], threshold: int = 5, window: int = 300) -> list[Finding]:
    findings: list[Finding] = []
    failures: dict[str, list[Event]] = defaultdict(list)
    for ev in sorted(events, key=lambda e: e.time):
        if ev.kind == "failed":
            failures[ev.ip].append(ev)
        elif ev.kind == "accepted" and failures.get(ev.ip):
            prior = failures[ev.ip]
            findings.append(Finding(
                "success_after_failures", ev.ip, prior[0].time, ev.time, len(prior),
                sorted({e.user for e in prior} | {ev.user}),
                f"login accepted for '{ev.user}' after {len(prior)} failures",
            ))
    for ip, fails in failures.items():
        recent: deque[Event] = deque()
        best = 0
        for ev in fails:
            recent.append(ev)
            while (ev.time - recent[0].time).total_seconds() > window:
                recent.popleft()
            best = max(best, len(recent))
        if best >= threshold:
            findings.append(Finding(
                "brute_force", ip, fails[0].time, fails[-1].time, len(fails),
                sorted({e.user for e in fails}),
                f"{best} failures within {window}s (total {len(fails)})",
            ))
    severity = {"success_after_failures": 0, "brute_force": 1}
    return sorted(findings, key=lambda f: (severity[f.kind], f.first_seen))
