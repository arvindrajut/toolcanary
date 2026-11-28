"""Estimate API spend from the token counts saved in runs/apbench (list prices, USD per million tokens)."""
import json
from pathlib import Path

PRICE = {  # input, output; older Fable prices assumed at the high end
    "claude-haiku-5-5": (0.10, 0.50), "claude-haiku-4-5-20251001": (1, 5),
    "claude-sonnet-4-6": (3, 15), "claude-sonnet-5": (3, 15), "claude-sonnet-5-5": (2, 10),
    "claude-opus-4-6": (5, 25), "claude-opus-4-7": (5, 25), "claude-opus-4-8": (5, 25),
    "claude-opus-5": (5, 25), "claude-opus-5-5": (4, 20),
    "claude-fable-5": (10, 50), "claude-fable-5-1": (10, 50), "claude-fable-5-2": (8, 40),
}


def spend(runs=Path(__file__).resolve().parent.parent.parent / "runs" / "apbench"):
    total, rows = 0.0, []
    for f in sorted(runs.glob("*.jsonl")):
        model = f.name.split("__")[0]
        pi, po = PRICE[model]
        rs = [json.loads(l) for l in open(f)]
        tin = sum(r.get("usage", {}).get("input", 0) for r in rs)
        tout = sum(r.get("usage", {}).get("output", 0) for r in rs)
        cost = tin / 1e6 * pi + tout / 1e6 * po
        total += cost
        rows.append((f.stem, len(rs), cost))
    return total, rows


if __name__ == "__main__":
    total, rows = spend()
    for name, n, c in rows:
        print(f"{name:55} n={n:3} ${c:6.2f}")
    print(f"TOTAL ${total:.2f}")
