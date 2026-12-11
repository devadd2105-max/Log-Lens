"""Command line: python -m loglens {simulate,scan,evaluate}"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .attack_map import describe
from .detect import Settings, detect_ssh, detect_web
from .evaluate import run, to_markdown
from .parse import parse_auth, parse_web
from .simulate import simulate

SGT = timezone(timedelta(hours=8))


def _t(ts: float) -> str:
    return datetime.fromtimestamp(ts, SGT).strftime("%d %b %H:%M:%S")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="loglens", description="Find attacks in SSH and web server logs.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("simulate", help="write a labelled practice day")
    s.add_argument("--day", type=int, default=0)
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--out", default="samples")
    c = sub.add_parser("scan", help="scan log files")
    c.add_argument("--auth", help="sshd log (auth.log or journalctl output)")
    c.add_argument("--web", help="web access log in combined format")
    c.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog lines, which carry none")
    c.add_argument("--json", action="store_true")
    e = sub.add_parser("evaluate", help="score the rules on simulated days")
    e.add_argument("--report", help="write a markdown report here")
    a = ap.parse_args(argv)

    if a.cmd == "simulate":
        auth, web, _, truth = simulate(a.seed, a.day)
        out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
        (out / "auth.log").write_text("\n".join(auth) + "\n")
        (out / "access.log").write_text("\n".join(web) + "\n")
        (out / "answers.json").write_text(json.dumps(sorted(truth), indent=1))
        print(f"wrote {len(auth):,} auth lines and {len(web):,} web lines to {out}/ ({len(truth)} attacker-technique pairs in answers.json)")
        return 0

    if a.cmd == "scan":
        if not (a.auth or a.web):
            ap.error("give --auth, --web or both")
        alerts = []
        if a.auth:
            with open(a.auth, errors="replace") as f:
                alerts += detect_ssh(parse_auth(f, a.year))
        if a.web:
            with open(a.web, errors="replace") as f:
                alerts += detect_web(parse_web(f))
        alerts.sort(key=lambda x: ({"high": 0, "medium": 1, "low": 2}[x.severity], x.start))
        if a.json:
            print(json.dumps([{**x.__dict__, "attack": describe(x.technique)} for x in alerts], indent=1))
            return 0
        if not alerts:
            print("No alerts.")
            return 0
        for x in alerts:
            d = describe(x.technique)
            print(f"[{x.severity.upper():6}] {_t(x.start)} to {_t(x.end)} SGT  {x.src}")
            print(f"         {x.technique} {d['name']} ({d['tactic']})")
            print(f"         {x.detail}")
            print(f"         Next: {d['next_step']}\n")
        print(f"{len(alerts)} alerts")
        return 0

    rows, req, n = run(days=range(40, 50))
    md = to_markdown(rows, req, n, range(40, 50))
    if a.report:
        Path(a.report).write_text(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
