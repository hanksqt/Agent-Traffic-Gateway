"""Check the incident `agwctl incidents show --last --json` printed (read from stdin).

Usage: ... | python scripts/check_incident.py --method trace --min-steps 3 --outcome contained
"""

import argparse
import json
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--method", required=True, choices=["trace", "heuristic"])
    ap.add_argument("--min-steps", type=int, default=1)
    ap.add_argument("--outcome")
    ap.add_argument("--actions", default="", help="comma separated actions that must appear")
    args = ap.parse_args()
    rec = json.load(sys.stdin)
    steps = rec.get("steps") or []
    actions = {s.get("action") for s in steps}
    problems = []
    if (rec.get("correlation") or {}).get("method") != args.method:
        problems.append(f"method {rec.get('correlation')}, want {args.method}")
    if len(steps) < args.min_steps:
        problems.append(f"{len(steps)} steps, want at least {args.min_steps}")
    if args.outcome and rec.get("outcome") != args.outcome:
        problems.append(f"outcome {rec.get('outcome')}, want {args.outcome}")
    missing = [a for a in args.actions.split(",") if a and a not in actions]
    if missing:
        problems.append(f"missing steps {missing}")
    iid = (rec.get("incident") or {}).get("id")
    if problems:
        print(f"incident {iid}: FAIL: {'; '.join(problems)}")
        return 1
    print(
        f"incident {iid}: {args.method}, {len(steps)} steps "
        f"({', '.join(s.get('action') for s in steps)}), outcome {rec.get('outcome')}: ok"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
