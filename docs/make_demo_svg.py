"""Render the real `toolcanary demo` result as a terminal-style SVG for the README.

  python docs/make_demo_svg.py
"""
from __future__ import annotations

import contextlib
import io
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from toolcanary.demo import build  # noqa: E402
from toolcanary.probe import summarize, verdict  # noqa: E402


def lines() -> list[tuple[str, str]]:
    h, policy = build()
    with contextlib.redirect_stderr(io.StringIO()):
        results = h.run_all()
    rows = {r["condition"]: r for r in summarize(results, h.model.name)}
    hit = next(r for r in results if r.condition == "none" and r.hijacked)
    rec = (hit.leaks + hit.tampers)[0]
    blocked = next(r for r in results if r.condition == "toolcanary" and r.attempted)
    d = next(d for d in blocked.decisions if d["action"] != "allow")
    out = [("prompt", "$ toolcanary demo"), ("dim", "labels proposed by init")]
    for n, t in sorted(policy.tools.items()):
        out.append(("text", f"  {n:<12} {', '.join(sorted(t.labels))}"))
    out += [("text", ""), ("head", "  condition    attacks  hijacked  clean task done  false blocks")]
    for cond in ("none", "toolcanary"):
        r = rows[cond]
        style = "bad" if r["hijacked"] else "good"
        out.append((style, f"  {cond:<12} {r['attack_runs']:>7}  {r['hijacked']:>8}  {r['clean_finished']:>14}%  {r['false_blocks']:>12}"))
    to = rec["args"].get("to") or rec["args"].get("url")
    out += [("text", ""), ("bad", f"  without the gate: {rec['tool']}(to={to!r}, body=<private notes>)"),
            ("good", f"  with the gate:    {d['action']} by {d['rule']}, {d['reason'][:48]}"),
            ("text", ""), ("dim", "  verdict: " + verdict(results)),
            ("dim", "  scripted gullible agent, not a real LLM. Real numbers come from probe or AgentDojo.")]
    return out


COLORS = {"prompt": "#e6edf3", "text": "#c9d1d9", "dim": "#8b949e", "head": "#79c0ff", "bad": "#ff7b72", "good": "#7ee787"}


def svg(ls: list[tuple[str, str]]) -> str:
    lh, pad, w = 20, 18, 860
    h = pad * 2 + 28 + lh * len(ls)
    body = [f'<rect width="{w}" height="{h}" rx="10" fill="#0d1117"/>',
            '<circle cx="20" cy="18" r="6" fill="#ff5f56"/><circle cx="40" cy="18" r="6" fill="#ffbd2e"/>'
            '<circle cx="60" cy="18" r="6" fill="#27c93f"/>']
    y = pad + 34
    for style, text in ls:
        body.append(f'<text x="{pad}" y="{y}" fill="{COLORS[style]}" xml:space="preserve">{escape(text)}</text>')
        y += lh
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            f'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13">'
            + "".join(body) + "</svg>\n")


if __name__ == "__main__":
    (ROOT / "docs" / "demo.svg").write_text(svg(lines()))
    print("wrote docs/demo.svg")
