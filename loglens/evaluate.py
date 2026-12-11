"""Measures the rules on simulated days they were never tuned on."""
from __future__ import annotations

from collections import Counter

from .detect import Settings, classify_request, detect_ssh, detect_web
from .parse import parse_auth, parse_web
from .simulate import simulate


def run(seed: int = 7, days=range(20, 30), settings: Settings = Settings()):
    tp, fp, fn = Counter(), Counter(), Counter()
    req = Counter()
    for day in days:
        auth, web, labels, truth = simulate(seed, day)
        wev = parse_web(web)
        alerts = detect_ssh(parse_auth(auth), settings) + detect_web(wev, settings)
        found = {a.key() for a in alerts}
        for k in found:
            (tp if k in truth else fp)[k[0]] += 1
        for k in truth - found:
            fn[k[0]] += 1
        for ev, lab in zip(wev, labels):
            hit = bool(classify_request(ev))
            req[("tp" if lab else "fp") if hit else ("fn" if lab else "tn")] += 1
    rows = []
    for t in sorted(set(tp) | set(fp) | set(fn)):
        p = tp[t] / (tp[t] + fp[t]) if tp[t] + fp[t] else 0.0
        r = tp[t] / (tp[t] + fn[t]) if tp[t] + fn[t] else 0.0
        rows.append((t, tp[t], fp[t], fn[t], p, r))
    return rows, req, len(list(days))


def hard_cases():
    """Score the payload rules on hand-written requests the simulator never makes."""
    from urllib.parse import quote_plus

    from .hard_cases import BENIGN, EVASIONS
    from .parse import WebEvent, deep_decode

    def ev(v):
        path = "/search?q=" + quote_plus(v)
        e = WebEvent(0, "x", "GET", path, 200, 0, "-", "-")
        e.decoded = deep_decode(path)
        return e
    caught = [(f, v, bool(classify_request(ev(v)))) for f, v in EVASIONS]
    flagged = [(v, classify_request(ev(v))) for v in BENIGN]
    return caught, flagged


def to_markdown(rows, req, n_days, days=None) -> str:
    span = f"days {days.start} to {days.stop - 1}, " if days is not None else ""
    out = [f"# Log-Lens evaluation", "",
           f"{n_days} simulated days ({span}seed 7). Each row counts attacking addresses, "
           "so one alert is one address caught for one technique.", "",
           "| Technique | Caught | False alarms | Missed | Precision | Recall |",
           "|---|---|---|---|---|---|"]
    for t, a, b, c, p, r in rows:
        out.append(f"| {t} | {a} | {b} | {c} | {p:.2f} | {r:.2f} |")
    total = sum(req.values())
    tp, fp, fn = req["tp"], req["fp"], req["fn"]
    out += ["", "## Single requests with attack payloads", "",
            f"{total:,} web requests, of which {tp + fn:,} carried a payload.", "",
            f"- Payload requests flagged: {tp:,} of {tp + fn:,} ({tp / max(1, tp + fn):.1%})",
            f"- Ordinary requests wrongly flagged: {fp:,} of {total - tp - fn:,}"]
    caught, flagged = hard_cases()
    out += ["", "## Hand-written hard cases", "",
            "The simulator's payloads come from the same families the rules look for, so the numbers above "
            "are an upper bound. These requests were written after the rules and the rules were not changed to fit them.", "",
            f"Evasions caught: **{sum(c for *_, c in caught)} of {len(caught)}**", "",
            "| Family | Payload | Caught |", "|---|---|---|"]
    out += [f"| {f} | `{v.replace('|', chr(92) + '|').replace(chr(10), chr(92) + 'n')}` | {'yes' if c else 'no'} |" for f, v, c in caught]
    fp_n = sum(1 for _, fam in flagged if fam)
    out += ["", f"Harmless searches wrongly flagged: **{fp_n} of {len(flagged)}**", "",
            "| Search | Flagged as |", "|---|---|"]
    out += [f"| `{v}` | {', '.join(fam) or 'not flagged'} |" for v, fam in flagged]
    return "\n".join(out) + "\n"
