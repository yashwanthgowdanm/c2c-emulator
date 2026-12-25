"""Beacon Finder: list connections that repeat like a timer, a common sign of malware calling home.

    python beacon_finder.py examples/connections.csv --known time.example --known updates.example
    python beacon_finder.py conn.log              # Zeek connection log

Needs only Python 3.9 or later. It reads times, sources and destinations. It sends nothing.
"""
import argparse
import csv
import json
import math
from collections import defaultdict
from datetime import datetime, timezone

NAMES = {
    "t": ["time", "ts", "timestamp", "date", "frame.time_epoch"],
    "src": ["src", "source", "src_ip", "source_ip", "id.orig_h", "ip.src"],
    "dst": ["dst", "destination", "dst_ip", "destination_ip", "host", "id.resp_h", "ip.dst"],
}


def quantile(s, q):
    i = (len(s) - 1) * q
    lo = math.floor(i)
    return s[lo] + (s[min(lo + 1, len(s) - 1)] - s[lo]) * (i - lo)


def clamp(v):
    return min(1.0, max(0.0, v))


def measure(times, start, end):
    """Steady gaps, evenly balanced gaps and constant activity each score 0 to 1."""
    t = sorted(times)
    g = sorted(b - a for a, b in zip(t, t[1:]))
    q1, mid, q3 = (quantile(g, q) for q in (0.25, 0.5, 0.75))
    mad = quantile(sorted(abs(v - mid) for v in g), 0.5)
    steady = clamp(1 - mad / mid) if mid > 0 else 0
    balanced = clamp(1 - abs((q3 + q1 - 2 * mid) / (q3 - q1))) if q3 > q1 else (1 if mid > 0 else 0)
    slots, span = min(24, len(t)), max(end - start, 1e-9)
    constant = len({min(slots - 1, int((v - start) / span * slots)) for v in t}) / slots
    return {"typical_gap": mid, "steady": steady, "balanced": balanced, "constant": constant,
            "score": 0.5 * steady + 0.2 * balanced + 0.3 * constant}


def seconds(text):
    try:
        return float(text)
    except ValueError:
        d = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()


def read(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        lines = f.read().splitlines()
    fields = next((x.split("\t")[1:] for x in lines if x.startswith("#fields")), None)
    if fields:
        table = [dict(zip(fields, x.split("\t"))) for x in lines if x and x[0] != "#"]
    else:
        table = list(csv.DictReader(lines))
    rows, skipped = [], 0
    for r in table:
        low = {(k or "").strip().lower(): v for k, v in r.items()}
        got = {k: next((low[n] for n in names if low.get(n)), None) for k, names in NAMES.items()}
        try:
            rows.append((seconds(got["t"]), got["src"], got["dst"]) if got["src"] and got["dst"] else 1 / 0)
        except (ValueError, TypeError, AttributeError, ZeroDivisionError):
            skipped += 1
    return rows, skipped


def analyse(rows, minimum=12, cutoff=0.7, known=()):
    groups, known = defaultdict(list), {k.lower() for k in known}
    for t, s, d in rows:
        groups[s, d].append(t)
    if not rows:
        return []
    start, end = min(r[0] for r in rows), max(r[0] for r in rows)
    out = []
    for (s, d), times in groups.items():
        if len(times) >= minimum:
            m = measure(times, start, end)
            verdict = "human" if m["score"] < cutoff else "known" if d.lower() in known else "check"
            out.append({"src": s, "dst": d, "connections": len(times), "verdict": verdict, **m})
    return sorted(out, key=lambda p: (p["verdict"] != "check", -p["score"]))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log")
    ap.add_argument("--known", action="append", default=[], metavar="HOST", help="destination that is allowed to be regular")
    ap.add_argument("--cutoff", type=float, default=0.7)
    ap.add_argument("--min", type=int, default=12, help="fewest connections needed to judge a pair")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    rows, skipped = read(a.log)
    pairs = analyse(rows, max(4, a.min), a.cutoff, a.known)
    if a.json:
        print(json.dumps(pairs))
        return
    check = [p for p in pairs if p["verdict"] == "check"]
    print(f"{len(rows)} connections read, {skipped} skipped, {len(pairs)} pairs judged, {len(check)} to check.")
    for p in check:
        print(f"  {p['score']:.2f}  {p['src']} -> {p['dst']}  {p['connections']} connections, about every {p['typical_gap']:.0f} s")


if __name__ == "__main__":
    main()
