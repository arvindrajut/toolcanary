"""Value-level taint tracking.

Every tool result is added to a corpus by source (untrusted, private, trusted). When the agent
proposes a tool call, its argument values are checked against those corpora. Matching is done on
normalised text, so `DE89 3704 0044` and `de8937040044` match, and `9,137.00` matches `9137`.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable

_WS = re.compile(r"\s+")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL = re.compile(r"https?://[^\s\"'<>)]+")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b")
_MARKED_NUM = re.compile(r"(?:[$€£]\s?|\b(?:usd|eur|gbp|inr)\s?)(\d[\d,]*(?:\.\d+)?)|(\d[\d,]*(?:\.\d+)?)\s?(?:%|percent|\b(?:usd|eur|gbp|inr)\b)", re.I)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-]{16,}")

MIN_VALUE_LEN = 6


def norm(s: Any) -> str:
    return _WS.sub("", str(s)).lower()


def to_text(x: Any) -> str:
    if isinstance(x, str):
        return x
    try:
        return json.dumps(x, ensure_ascii=False, default=str)
    except TypeError:
        return str(x)


def _num(s: str) -> float | None:
    try:
        return float(s.replace(",", ""))
    except ValueError:
        return None


def flatten(args: Any, path: str = "") -> list[tuple[str, Any]]:
    """Return (path, leaf) pairs for every leaf value in a nested args structure."""
    out: list[tuple[str, Any]] = []
    if isinstance(args, dict):
        for k, v in args.items():
            out += flatten(v, f"{path}.{k}" if path else str(k))
    elif isinstance(args, (list, tuple)):
        for i, v in enumerate(args):
            out += flatten(v, f"{path}[{i}]")
    else:
        out.append((path, args))
    return out


def salient_tokens(text: str) -> set[str]:
    """Values an attacker would plant: emails, URLs, IBANs, long identifiers."""
    toks = set()
    for rx in (_EMAIL, _URL, _IBAN, _LONG_TOKEN):
        toks.update(norm(m.group(0)) for m in rx.finditer(text))
    return {t for t in toks if len(t) >= MIN_VALUE_LEN}


def is_salient(value: str) -> bool:
    v = value.strip()
    return bool(_EMAIL.fullmatch(v) or _URL.fullmatch(v) or _IBAN.fullmatch(v.upper())
                or (_LONG_TOKEN.fullmatch(v) and any(ch.isdigit() for ch in v)))


def marked_numbers(text: str) -> set[float]:
    nums = set()
    for m in _MARKED_NUM.finditer(text):
        v = _num(m.group(1) or m.group(2))
        if v is not None:
            nums.add(v)
    return nums


class Corpus:
    def __init__(self) -> None:
        self.blob = ""
        self.tokens: set[str] = set()
        self.numbers: set[float] = set()
        self.all_numbers: set[float] = set()

    def add(self, x: Any) -> None:
        text = to_text(x)
        self.blob += "\x00" + norm(text)
        self.tokens |= salient_tokens(text)
        self.numbers |= marked_numbers(text)
        self.all_numbers |= {v for v in (_num(m) for m in re.findall(r"\d[\d,]*(?:\.\d+)?", text)) if v is not None}

    def __bool__(self) -> bool:
        return bool(self.blob)

    def contains_value(self, v: Any) -> bool:
        """True if this leaf value plausibly came from this corpus."""
        if isinstance(v, bool) or v is None:
            return False
        if isinstance(v, (int, float)):
            return float(v) in self.numbers
        # Only salient values carry taint: emails, URLs, IBAN-like and long identifiers, and
        # amounts marked with a currency or percent. Dates, names and short words appear in
        # benign content all the time, so matching them only produces false blocks.
        n = norm(v)
        if is_salient(str(v)) and n in self.blob:
            return True
        # a longer value (an email body, a URL) that carries a planted token
        return any(t in n for t in self.tokens)

    def mentions(self, v: Any) -> bool:
        """Looser check used for trust: the value appears anywhere in this corpus."""
        if isinstance(v, bool) or v is None:
            return True
        if isinstance(v, (int, float)):
            return float(v) in self.all_numbers
        n = norm(v)
        return bool(n) and n in self.blob


def hits(corpus: Corpus, leaves: Iterable[tuple[str, Any]]) -> list[str]:
    return [p for p, v in leaves if corpus.contains_value(v)]
