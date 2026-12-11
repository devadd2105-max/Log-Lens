"""Parsers for OpenSSH auth logs and web access logs (combined log format)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import unquote_plus

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


@dataclass
class AuthEvent:
    ts: float
    host: str
    kind: str          # failed, invalid_user, accepted, disconnect
    user: str
    src: str
    method: str = ""
    line_no: int = 0


@dataclass
class WebEvent:
    ts: float
    src: str
    method: str
    path: str
    status: int
    size: int
    referrer: str
    agent: str
    line_no: int = 0
    decoded: str = field(default="", repr=False)


# syslog style: "Mar  3 14:02:11 web01 sshd[2211]: Failed password for root from 203.0.113.9 port 51022 ssh2"
# or ISO style:  "2027-03-03T14:02:11+08:00 web01 sshd[2211]: ..."
_SYSLOG = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$")
_ISO = re.compile(r"^(?P<iso>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$")

_FAILED = re.compile(r"^Failed (?P<method>password|publickey|keyboard-interactive/pam) for (?P<invalid>invalid user )?(?P<user>\S*) from (?P<src>[0-9a-fA-F:.]+) port \d+")
_INVALID = re.compile(r"^Invalid user (?P<user>\S*) from (?P<src>[0-9a-fA-F:.]+)(?: port \d+)?")
_ACCEPTED = re.compile(r"^Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<src>[0-9a-fA-F:.]+) port \d+")


def _syslog_ts(mon: str, day: str, hms: str, year: int) -> float:
    h, m, s = (int(x) for x in hms.split(":"))
    return datetime(year, MONTHS[mon], int(day), h, m, s, tzinfo=timezone.utc).timestamp()


def parse_auth(lines, year: int = 2027) -> list[AuthEvent]:
    """Parse sshd lines. Syslog lines carry no year or zone, so they are read as UTC in `year`."""
    out: list[AuthEvent] = []
    for no, raw in enumerate(lines, 1):
        line = raw.rstrip("\n")
        m = _SYSLOG.match(line)
        if m:
            ts = _syslog_ts(m["mon"], m["day"], m["time"], year)
        else:
            m = _ISO.match(line)
            if not m:
                continue
            ts = datetime.fromisoformat(m["iso"].replace("Z", "+00:00")).timestamp()
        host, msg = m["host"], m["msg"]
        f = _FAILED.match(msg)
        if f:
            kind = "invalid_user" if f["invalid"] else "failed"
            out.append(AuthEvent(ts, host, kind, f["user"], f["src"], f["method"], no))
            continue
        i = _INVALID.match(msg)
        if i:
            # sshd logs "Invalid user" and then "Failed password for invalid user";
            # keep only the second so one guess is counted once.
            continue
        a = _ACCEPTED.match(msg)
        if a:
            out.append(AuthEvent(ts, host, "accepted", a["user"], a["src"], a["method"], no))
    return out


# 203.0.113.9 - - [03/Mar/2027:14:02:11 +0800] "GET /a?b=c HTTP/1.1" 200 512 "-" "curl/8.0"
_COMBINED = re.compile(
    r'^(?P<src>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<ref>[^"]*)" "(?P<agent>[^"]*)")?')


def deep_decode(s: str, rounds: int = 3) -> str:
    """URL-decode up to `rounds` times, so double-encoded payloads (%2527) are seen too."""
    prev = s
    for _ in range(rounds):
        cur = unquote_plus(prev)
        if cur == prev:
            break
        prev = cur
    return prev


def parse_web(lines) -> list[WebEvent]:
    out: list[WebEvent] = []
    for no, raw in enumerate(lines, 1):
        m = _COMBINED.match(raw.rstrip("\n"))
        if not m:
            continue
        try:
            ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError:
            continue
        parts = m["req"].split(" ")
        method, path = (parts[0], parts[1]) if len(parts) >= 2 else ("-", m["req"])
        size = 0 if m["size"] == "-" else int(m["size"])
        ev = WebEvent(ts, m["src"], method, path, int(m["status"]), size,
                      m["ref"] or "-", m["agent"] or "-", no)
        ev.decoded = deep_decode(path)
        out.append(ev)
    return out
