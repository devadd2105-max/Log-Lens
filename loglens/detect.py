"""Detection rules. Each returns Alert objects mapped to an ATT&CK technique."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from .parse import AuthEvent, WebEvent


@dataclass
class Alert:
    technique: str
    src: str
    start: float
    end: float
    count: int
    severity: str           # low, medium, high
    detail: str
    lines: list[int] = field(default_factory=list)

    def key(self):
        return (self.technique, self.src)


@dataclass
class Settings:
    brute_window: int = 600        # seconds
    brute_min_failures: int = 10
    brute_max_users: int = 3
    spray_window: int = 1800
    spray_min_users: int = 8
    success_lookback: int = 3600
    success_min_failures: int = 5
    scan_window: int = 300
    scan_min_requests: int = 20
    scan_min_404_share: float = 0.5


def _windows(events, width):
    """Yield (i, j) so events[i:j] are inside `width` seconds of events[i]; events sorted by ts."""
    j = 0
    for i in range(len(events)):
        if j < i:
            j = i
        while j < len(events) and events[j].ts - events[i].ts <= width:
            j += 1
        yield i, j


def _merge(alerts: list[Alert]) -> list[Alert]:
    """Join alerts for the same technique and source that overlap or touch."""
    alerts.sort(key=lambda a: (a.technique, a.src, a.start))
    out: list[Alert] = []
    for a in alerts:
        last = out[-1] if out else None
        if last and last.key() == a.key() and a.start <= last.end + 60:
            last.end = max(last.end, a.end)
            new = sorted(set(last.lines) | set(a.lines))
            last.lines, last.count = new, len(new)
            if a.severity == "high":
                last.severity = "high"
        else:
            out.append(a)
    return out


# ---------------------------------------------------------------- SSH

def detect_ssh(events: list[AuthEvent], s: Settings = Settings()) -> list[Alert]:
    alerts: list[Alert] = []
    by_src: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in sorted(events, key=lambda e: e.ts):
        by_src[e.src].append(e)

    for src, evs in by_src.items():
        fails = [e for e in evs if e.kind in ("failed", "invalid_user")]
        # password guessing: many failures, few accounts
        for i, j in _windows(fails, s.brute_window):
            win = fails[i:j]
            users = {e.user for e in win}
            if len(win) >= s.brute_min_failures and len(users) <= s.brute_max_users:
                alerts.append(Alert("T1110.001", src, win[0].ts, win[-1].ts, len(win), "medium",
                                    f"{len(win)} failed sign-ins for {', '.join(sorted(users))}",
                                    [e.line_no for e in win]))
        # spraying: many accounts
        for i, j in _windows(fails, s.spray_window):
            win = fails[i:j]
            users = {e.user for e in win}
            if len(users) >= s.spray_min_users:
                alerts.append(Alert("T1110.003", src, win[0].ts, win[-1].ts, len(win), "medium",
                                    f"failed sign-ins for {len(users)} different accounts",
                                    [e.line_no for e in win]))
        # success after a run of failures
        for e in evs:
            if e.kind != "accepted":
                continue
            last_ok = max((x.ts for x in evs if x.kind == "accepted" and x.ts < e.ts), default=float("-inf"))
            start = max(e.ts - s.success_lookback, last_ok)   # failures since the last good sign-in only
            prior = [f for f in fails if start < f.ts < e.ts]
            if len(prior) >= s.success_min_failures:
                alerts.append(Alert("T1078", src, prior[0].ts, e.ts, len(prior) + 1, "high",
                                    f"{e.user} signed in after {len(prior)} failures from the same address",
                                    [f.line_no for f in prior] + [e.line_no]))
    merged = _merge(alerts)
    for a in merged:  # recompute the detail of merged guessing/spraying alerts
        if a.technique in ("T1110.001", "T1110.003"):
            a.detail = f"{a.count} failed sign-ins" + (" across many accounts" if a.technique == "T1110.003" else "")
    return merged


# ---------------------------------------------------------------- web

SIGNATURES = {
    "SQL injection": [
        r"'\s*(or|and)\s+('?\w+'?\s*=\s*'?\w+|true|false)",
        r"\bunion\b[\s(]+(all\s+)?select\b",
        r"\b(sleep|benchmark|pg_sleep)\s*\(",
        r"\bwaitfor\s+delay\b",
        r"\binformation_schema\b",
        r"'\s*;\s*(drop|insert|update|delete|select)\b",
        r"'\s*(--|#)",
    ],
    "path traversal": [
        r"(\.\.[/\\]){2,}",
        r"/etc/(passwd|shadow|hosts)\b",
        r"\b(win\.ini|boot\.ini)\b",
        r"\.\.[/\\].*%00|\x00",
    ],
    "command injection": [
        r"[;|`]\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh)\b",
        r"\$\((cat|id|whoami|uname|wget|curl)\b",
        r"&&\s*(id|whoami|uname|cat)\b",
    ],
}
_SIG = {k: [re.compile(p, re.I) for p in v] for k, v in SIGNATURES.items()}

SCANNER_AGENTS = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|feroxbuster|ffuf", re.I)


def classify_request(ev: WebEvent) -> list[str]:
    """Return the payload families found in a request's decoded path."""
    text = ev.decoded
    return [name for name, pats in _SIG.items() if any(p.search(text) for p in pats)]


def detect_web(events: list[WebEvent], s: Settings = Settings()) -> list[Alert]:
    alerts: list[Alert] = []
    by_src: dict[str, list[WebEvent]] = defaultdict(list)
    for e in sorted(events, key=lambda e: e.ts):
        by_src[e.src].append(e)

    for src, evs in by_src.items():
        hits = [(e, classify_request(e)) for e in evs]
        hits = [(e, fam) for e, fam in hits if fam]
        if hits:
            fams = sorted({f for _, fam in hits for f in fam})
            ok = [e for e, _ in hits if 200 <= e.status < 300]
            sev = "high" if ok else "medium"
            note = f"; {len(ok)} got a 2xx response" if ok else "; none got a 2xx response"
            alerts.append(Alert("T1190", src, hits[0][0].ts, hits[-1][0].ts, len(hits), sev,
                                f"{len(hits)} requests with {', '.join(fams)} payloads{note}",
                                [e.line_no for e, _ in hits]))
        tool = [e for e in evs if SCANNER_AGENTS.search(e.agent)]
        if tool:
            alerts.append(Alert("T1595.002", src, tool[0].ts, tool[-1].ts, len(tool), "medium",
                                f"{len(tool)} requests from a scanner tool ({SCANNER_AGENTS.search(tool[0].agent).group(0)})",
                                [e.line_no for e in tool]))
        for i, j in _windows(evs, s.scan_window):
            win = evs[i:j]
            if len(win) < s.scan_min_requests:
                continue
            miss = sum(1 for e in win if e.status == 404)
            if miss / len(win) >= s.scan_min_404_share:
                alerts.append(Alert("T1595.002", src, win[0].ts, win[-1].ts, len(win), "low",
                                    f"{miss} of {len(win)} requests were for missing pages",
                                    [e.line_no for e in win]))
    merged = _merge(alerts)
    for a in merged:
        if a.technique == "T1595.002" and a.count > 0 and "scanner tool" not in a.detail:
            a.detail = f"{a.count} requests, mostly for missing pages"
    return merged
