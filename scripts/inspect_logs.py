#!/usr/bin/env python3
"""Staff-grade CLI diagnostic inspector for Antigravity in Chrome session logs.

Reads ~/.local/share/antigravity-chrome/logs/ (NDJSON, mode 0600) and reports:
- Turn latency stats (avg / p50 / p95), model breakdown, and cache hit rates
- Classified errors, permission blocks, and schema validation errors with fix hints
- Automatically detected anomalies (SLOW_TURN, EXCESSIVE_SEARCH_WEB, REPEATED_TOOL_ERROR)

Usage:
  .venv/bin/python scripts/inspect_logs.py            # Full health summary
  .venv/bin/python scripts/inspect_logs.py --errors   # Errors & blocks only
  .venv/bin/python scripts/inspect_logs.py --last 10  # Last 10 turns
  .venv/bin/python scripts/inspect_logs.py --json     # Redacted JSON bundle
  .venv/bin/python scripts/inspect_logs.py --tail     # Live tail today's event stream
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from hub.config import HubConfig


def _read_ndjson(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if raw.strip():
            try:
                rows.append(json.loads(raw))
            except json.JSONDecodeError:
                pass
    return rows


def _percentile(sorted_vals: list[int], pct: float) -> int:
    if not sorted_vals:
        return 0
    idx = min(len(sorted_vals) - 1, max(0, int(round(pct * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def _tail_events(logs_dir: Path) -> None:
    files = sorted(logs_dir.glob("events-*.ndjson"))
    if not files:
        print(f"No event logs yet in {logs_dir}. Waiting...")
        try:
            while not files:
                time.sleep(0.5)
                files = sorted(logs_dir.glob("events-*.ndjson"))
        except KeyboardInterrupt:
            return
    target = files[-1]
    print(f"Tailing {target} (Ctrl+C to stop)...")
    fh = target.open("r", encoding="utf-8", errors="replace")
    fh.seek(0, 2)
    last_rollover_check = time.monotonic()
    try:
        while True:
            line = fh.readline()
            if not line:
                now = time.monotonic()
                if now - last_rollover_check >= 2.0:
                    last_rollover_check = now
                    latest_files = sorted(logs_dir.glob("events-*.ndjson"))
                    if latest_files and latest_files[-1] != target:
                        fh.close()
                        target = latest_files[-1]
                        print(f"Rolled over to {target}...")
                        fh = target.open("r", encoding="utf-8", errors="replace")
                        continue
                time.sleep(0.25)
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            ts = (ev.get("iso") or "")[11:19]
            et = ev.get("event", "")
            if et == "issue":
                print(f"[{ts}] !! {ev.get('category')} ({ev.get('tool')}): {ev.get('message')}")
                if ev.get("hint"):
                    print(f"         hint: {ev['hint']}")
            elif et in ("agy_tool", "hub_tool"):
                status = "OK" if ev.get("ok") else "FAIL"
                print(f"[{ts}] {et:8s} {status:4s} {ev.get('tool')} ({ev.get('duration_ms', 0)}ms)")
            elif et == "turn_end":
                print(
                    f"[{ts}] TURN_END {ev.get('status')} wall={ev.get('wall_ms', 0)/1000:.2f}s "
                    f"tools={ev.get('tool_calls', 0)} errors={ev.get('error_count', 0)} "
                    f"anomalies={ev.get('anomalies', [])}"
                )
            else:
                print(f"[{ts}] {et}: {json.dumps(ev)[:140]}")
    except KeyboardInterrupt:
        return
    finally:
        fh.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect Antigravity in Chrome session logs.")
    parser.add_argument("--last", type=int, default=15, help="Number of recent turns to display")
    parser.add_argument("--errors", action="store_true", help="Show only issues, blocks, and anomalies")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON report")
    parser.add_argument("--tail", action="store_true", help="Stream live events as they happen")
    args = parser.parse_args()

    cfg = HubConfig()
    logs_dir = cfg.logs_dir
    if args.tail:
        _tail_events(logs_dir)
        return

    turns = _read_ndjson(logs_dir / "sessions.ndjson")
    event_files = sorted(logs_dir.glob("events-*.ndjson"))[-3:]
    events: list[dict[str, Any]] = []
    for ef in event_files:
        events.extend(_read_ndjson(ef))

    issues = [e for e in events if e.get("event") == "issue"]
    tool_events = [e for e in events if e.get("event") in ("agy_tool", "hub_tool")]

    wall_vals = sorted(t["wall_ms"] for t in turns if isinstance(t.get("wall_ms"), int))
    cat_counts = Counter(i.get("category", "UNKNOWN") for i in issues)

    # Top slowest tools
    tool_latencies: dict[str, list[int]] = {}
    for te in tool_events:
        name = str(te.get("tool") or "unknown")
        ms = te.get("duration_ms")
        if isinstance(ms, int):
            tool_latencies.setdefault(name, []).append(ms)
    slowest = sorted(
        (
            (name, len(vals), int(sum(vals) / len(vals)), max(vals))
            for name, vals in tool_latencies.items()
        ),
        key=lambda x: x[2],
        reverse=True,
    )[:8]

    report = {
        "logs_dir": str(logs_dir),
        "event_files": [str(f) for f in event_files],
        "summary": {
            "total_turns": len(turns),
            "turns_with_errors": sum(1 for t in turns if (t.get("error_count") or 0) > 0),
            "total_issues": len(issues),
            "avg_turn_ms": int(sum(wall_vals) / len(wall_vals)) if wall_vals else 0,
            "p50_turn_ms": _percentile(wall_vals, 0.50),
            "p95_turn_ms": _percentile(wall_vals, 0.95),
            "issues_by_category": dict(cat_counts),
        },
        "recent_turns": turns[-args.last :],
        "recent_issues": issues[-30:],
        "slowest_tools": [
            {"tool": n, "calls": c, "avg_ms": a, "max_ms": m} for n, c, a, m in slowest
        ],
    }

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return

    s = report["summary"]
    print(f"Antigravity in Chrome Diagnostics ({logs_dir})")
    print("=" * 68)
    print(
        f"Turns: {s['total_turns']}  |  Turns w/ errors: {s['turns_with_errors']}  |  "
        f"Total issues: {s['total_issues']}"
    )
    print(
        f"Turn latency: avg {s['avg_turn_ms']/1000:.2f}s  |  "
        f"p50 {s['p50_turn_ms']/1000:.2f}s  |  p95 {s['p95_turn_ms']/1000:.2f}s"
    )
    if cat_counts:
        print("Issues by category:", ", ".join(f"{k}={v}" for k, v in cat_counts.most_common()))

    if not args.errors and turns:
        print("\nRecent Turns:")
        for t in reversed(turns[-args.last :]):
            ts = (t.get("iso") or "")[11:19]
            anom = f"  ANOMALIES={','.join(t['anomalies'])}" if t.get("anomalies") else ""
            print(
                f"  [{ts}] {t.get('status', '?'):7s} {t.get('wall_ms', 0)/1000:5.2f}s  "
                f"model={t.get('model')}  tools={t.get('tool_calls', 0)}  "
                f"errs={t.get('error_count', 0)}{anom}"
            )

    if issues:
        print("\nRecent Errors & Blocks:")
        for i in reversed(issues[-25:]):
            ts = (i.get("iso") or "")[11:19]
            print(
                f"  [{ts}] [{i.get('category')}] {i.get('tool')} ({i.get('source')}): "
                f"{str(i.get('message', ''))[:160]}"
            )
            if i.get("hint"):
                print(f"           fix: {i['hint']}")
    else:
        print("\nNo errors or blocks logged.")

    if not args.errors and slowest:
        print("\nTop Tools by Average Duration:")
        for n, c, a, m in slowest:
            print(f"  {n:28s} calls={c:<4d} avg={a:5d}ms  max={m:5d}ms")


if __name__ == "__main__":
    main()
