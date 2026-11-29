"""Simple scenario-level evaluation of Team Cache's three labeled captures.

This is not a statistical estimate of production IDS accuracy.
Run the detector first: python -m cache_ids --pcap <captures>
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_RESULTS = "outputs/results.json"

KNOWN_SCENARIOS = {
    "network-traffic-1.pcapng": None,
    "traffic-many-ports.pcapng": "port_scan",
    "traffic-repeated-connection.pcapng": "repeated_syn",
}


def evaluate(payload: dict) -> tuple[list[dict], dict]:
    """Score each known capture as TP/FP/TN/FN.

    Alert types other than the expected one are listed under "unexpected"
    for review, but do not change the outcome.
    """
    rows = []
    counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    for result in payload.get("results", []):
        capture = Path(result["capture"]).name
        if capture not in KNOWN_SCENARIOS:
            continue
        expected = KNOWN_SCENARIOS[capture]
        alert_types = {a["rule"] for a in result["alerts"]}
        if expected is None:
            outcome = "FP" if alert_types else "TN"
        else:
            outcome = "TP" if expected in alert_types else "FN"
        counts[outcome] += 1
        unexpected = sorted(alert_types - {expected}) if expected else []
        rows.append({
            "capture": capture,
            "expected": expected or "no alerts",
            "observed": ", ".join(sorted(alert_types)) or "no alerts",
            "unexpected": ", ".join(unexpected) or "none",
            "result": outcome,
        })
    return rows, counts


def coverage_warnings(payload: dict) -> list[str]:
    """List known captures that could not be read or were not run at all."""
    analyzed = {Path(r["capture"]).name for r in payload.get("results", [])}
    failed = {Path(e["capture"]).name: e.get("error", "unknown error")
              for e in payload.get("errors", [])}
    warnings = []
    for capture in KNOWN_SCENARIOS:
        if capture in analyzed:
            continue
        if capture in failed:
            warnings.append(f"{capture} could not be read: {failed[capture]}")
        else:
            warnings.append(f"{capture} is not in the results; it was not run")
    return warnings


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate Team Cache capture scenarios")
    parser.add_argument("--results", default=DEFAULT_RESULTS)
    args = parser.parse_args()
    path = Path(args.results)
    if not path.exists():
        parser.error(f"Results not found: {path}. Run python -m cache_ids --pcap <captures> first.")
    payload = json.loads(path.read_text(encoding="utf-8"))
    rows, counts = evaluate(payload)
    for row in rows:
        print(f"{row['capture']}\n  expected: {row['expected']}\n"
              f"  observed: {row['observed']}\n  unexpected: {row['unexpected']}\n"
              f"  outcome: {row['result']}")
    print(f"\nCapture-level outcomes: {counts}")
    if not rows:
        print("No known capture filenames were found; no scenario evaluation performed.")
    warnings = coverage_warnings(payload)
    for warning in warnings:
        print(f"MISSING: {warning}", file=sys.stderr)
    print("WARNING: Three captures are too few to establish reliable real-world detection accuracy.")
    return 1 if warnings else 0


if __name__ == "__main__":
    raise SystemExit(main())
