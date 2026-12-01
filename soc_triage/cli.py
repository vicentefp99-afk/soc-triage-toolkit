"""Command-line entry point: ``soc-triage {hunt,ioc,authlog,timeline} ...``"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import authlog, hunt, ioc, timeline


def _read(path: str) -> str:
    return sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8", errors="replace")


def cmd_ioc(args) -> int:
    found = ioc.extract(_read(args.file), include_private_ips=args.private)
    if args.format == "json":
        print(json.dumps([asdict(i) for i in found], indent=2, ensure_ascii=False))
    elif args.format == "csv":
        print("type,value")
        for i in found:
            print(f"{i.type},{i.value}")
    else:
        width = max((len(i.type) for i in found), default=4)
        for i in found:
            print(f"{i.type:<{width}}  {i.defanged() if args.defang else i.value}")
    return 0


def cmd_authlog(args) -> int:
    events = authlog.parse(_read(args.file).splitlines(), year=args.year)
    findings = authlog.analyse(events, threshold=args.threshold, window=args.window)
    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2, default=str))
    else:
        print(f"{len(events)} sshd events parsed, {len(findings)} findings")
        for f in findings:
            label = "CRITICAL" if f.kind == "success_after_failures" else "HIGH"
            print(f"[{label}] {f.kind} {f.ip}  {f.first_seen} -> {f.last_seen}  {f.detail}  users={','.join(f.users)}")
    return 1 if findings else 0


def cmd_timeline(args) -> int:
    rows = timeline.build(_read(args.file).splitlines())
    if args.only_suspicious:
        rows = [r for r in rows if r.suspicious]
    print(timeline.to_csv(rows) if args.format == "csv" else timeline.to_markdown(rows))
    return 0


def cmd_hunt(args) -> int:
    rules = hunt.load_rules(Path(args.rules)) if args.rules else hunt.load_rules()
    result = hunt.hunt(_read(args.file).splitlines(), rules)
    if args.format == "json":
        print(json.dumps([asdict(h) for h in result.hits], indent=2, ensure_ascii=False))
    else:
        print(hunt.to_markdown(result))
    return 1 if result.hits else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="soc-triage", description="SOC triage helpers")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ioc", help="extract IoCs from a report, email or log ('-' for stdin)")
    p.add_argument("file")
    p.add_argument("--format", choices=["table", "json", "csv"], default="table")
    p.add_argument("--defang", action="store_true", help="print indicators defanged")
    p.add_argument("--private", action="store_true", help="keep private/reserved IP addresses")
    p.set_defaults(func=cmd_ioc)

    p = sub.add_parser("authlog", help="find SSH brute force in a Linux auth.log")
    p.add_argument("file")
    p.add_argument("--threshold", type=int, default=5, help="failures that count as brute force")
    p.add_argument("--window", type=int, default=300, help="sliding window in seconds")
    p.add_argument("--year", type=int, default=2026, help="year of the log (auth.log omits it)")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_authlog)

    p = sub.add_parser("timeline", help="timeline of key Windows events from JSON lines")
    p.add_argument("file")
    p.add_argument("--format", choices=["markdown", "csv"], default="markdown")
    p.add_argument("--only-suspicious", action="store_true")
    p.set_defaults(func=cmd_timeline)

    p = sub.add_parser("hunt", help="run Sigma rules over exported Windows/Sysmon events (JSON lines)")
    p.add_argument("file")
    p.add_argument("--rules", help="folder of Sigma rules (default: the bundled set)")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.set_defaults(func=cmd_hunt)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
