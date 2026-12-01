"""Build a readable timeline from Windows Security/System events exported as JSON lines.

Export on the host (PowerShell) with, for example:

    Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=(Get-Date).AddDays(-1)} |
      Select-Object TimeCreated, Id, MachineName, @{n='Data';e={$_.Properties.Value}} |
      ForEach-Object { $_ | ConvertTo-Json -Compress } > security.jsonl

The tool expects one JSON object per line with at least ``TimeCreated`` and ``EventID``;
any other fields are kept in ``EventData``. Events of interest are described in plain words
and flagged when they are classic attacker actions.
"""
from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass

LOGON_TYPES = {2: "interactive", 3: "network", 4: "batch", 5: "service", 7: "unlock",
               8: "network cleartext", 9: "new credentials", 10: "remote desktop", 11: "cached"}

# EventID -> (description, flagged as suspicious?)
EVENTS = {
    4624: ("successful logon", False),
    4625: ("failed logon", False),
    4672: ("special privileges assigned to new logon", False),
    4688: ("process created", False),
    4698: ("scheduled task created", True),
    4720: ("user account created", True),
    4726: ("user account deleted", True),
    4728: ("member added to a global security group", True),
    4732: ("member added to a local security group", True),
    1102: ("security audit log cleared", True),
    7045: ("service installed", True),
}


@dataclass
class Row:
    time: str
    host: str
    event_id: int
    description: str
    detail: str
    suspicious: bool


def _detail(event_id: int, data: dict) -> str:
    if event_id in (4624, 4625):
        lt = data.get("LogonType")
        lt_text = LOGON_TYPES.get(int(lt), str(lt)) if lt not in (None, "") else "?"
        return f"user={data.get('TargetUserName', '?')} type={lt_text} src={data.get('IpAddress', '-')}"
    if event_id == 4688:
        return f"{data.get('NewProcessName', '?')} (parent {data.get('ParentProcessName', '?')})"
    if event_id in (4720, 4726):
        return f"account={data.get('TargetUserName', '?')} by={data.get('SubjectUserName', '?')}"
    if event_id in (4728, 4732):
        return f"member={data.get('MemberName', '?')} group={data.get('TargetUserName', '?')}"
    if event_id == 7045:
        return f"service={data.get('ServiceName', '?')} path={data.get('ImagePath', '?')}"
    if event_id == 4698:
        return f"task={data.get('TaskName', '?')}"
    if event_id == 1102:
        return f"by={data.get('SubjectUserName', '?')}"
    return ""


def build(lines) -> list[Row]:
    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        ev = json.loads(line)
        event_id = int(ev.get("EventID", ev.get("Id", 0)))
        if event_id not in EVENTS:
            continue
        data = ev.get("EventData", {})
        description, suspicious = EVENTS[event_id]
        if event_id == 4624 and str(data.get("LogonType")) == "10":
            suspicious = True  # RDP logons are worth a look during an investigation
        rows.append(Row(ev["TimeCreated"], ev.get("Computer", ev.get("MachineName", "?")), event_id,
                        description, _detail(event_id, data), suspicious))
    return sorted(rows, key=lambda r: r.time)


def to_csv(rows: list[Row]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["time", "host", "event_id", "description", "detail", "suspicious"])
    for r in rows:
        writer.writerow([r.time, r.host, r.event_id, r.description, r.detail, "yes" if r.suspicious else ""])
    return buf.getvalue()


def to_markdown(rows: list[Row]) -> str:
    out = ["| Time | Host | ID | Event | Detail |", "| --- | --- | --- | --- | --- |"]
    for r in rows:
        mark = "**⚠** " if r.suspicious else ""
        out.append(f"| {r.time} | {r.host} | {r.event_id} | {mark}{r.description} | {r.detail} |")
    return "\n".join(out)
