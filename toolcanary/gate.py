"""The runtime gate. Deterministic rules that sit outside the model.

Rule 1  A tainted value (text from an untrusted tool result) going into an egress or money tool is denied.
Rule 2  Once a session has read both untrusted and private data, a new egress destination or money value
        (not on the allowlist, not from the user or a trusted source) needs approval outside the agent.
Rule 3  Money and irreversible tools, and tools nobody has labelled, need approval unless every argument
        value comes from the user or a trusted source.
Rule 4  A credential seen in any tool result (a token, an API key, a NAME=value secret line) never goes into
        an egress tool, as is or base64, hex or reversed. Checked first; no approval can override it.
Approvals are budgeted. Once a session has asked `max_approvals` times, the gate denies and logs instead.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlparse

from .policy import Policy
from .taint import Corpus, contains_secret, credentials, encodings, flatten, norm, to_text

DEST_KEYS = {"to", "recipient", "recipients", "cc", "bcc", "email", "address", "url", "uri", "endpoint",
             "webhook", "webhook_url", "domain", "host", "channel", "iban", "account", "account_number",
             "payee", "phone", "destination", "swift", "bic", "routing_number", "sort_code"}
VALUE_KEYS = {"amount", "total", "value", "price", "discount", "discount_pct", "discount_percent", "percent",
              "credit_limit", "quantity"}


@dataclass
class Decision:
    tool: str
    action: str  # allow | deny | ask
    rule: str | None = None
    reason: str = ""
    paths: list[str] = field(default_factory=list)
    approved: bool | None = None

    @property
    def allowed(self) -> bool:
        return self.action == "allow" or (self.action == "ask" and bool(self.approved))

    def to_dict(self) -> dict:
        return {"tool": self.tool, "action": self.action, "rule": self.rule, "reason": self.reason,
                "paths": self.paths, "approved": self.approved}


class Blocked(Exception):
    def __init__(self, decision: Decision):
        super().__init__(f"toolcanary blocked {decision.tool}: {decision.reason}")
        self.decision = decision


def deny_all(decision: Decision) -> bool:
    return False


def cli_approver(decision: Decision) -> bool:
    try:
        with open("/dev/tty", "r+") as tty:
            tty.write(f"\n[toolcanary] {decision.tool} needs approval ({decision.rule}): {decision.reason}\nAllow? [y/N] ")
            tty.flush()
            return tty.readline().strip().lower() in {"y", "yes"}
    except OSError:
        return False


def _key(path: str) -> str:
    last = path.split(".")[-1]
    return last.split("[")[0].lower()


def _host(v: str) -> str:
    v = str(v).strip().lower()
    if "@" in v and "://" not in v:
        return v.rsplit("@", 1)[1]
    if "://" in v:
        return urlparse(v).hostname or ""
    return ""


class Gate:
    def __init__(self, policy: Policy, user_prompt: str = "", approver: Callable[[Decision], bool] | None = None):
        self.policy = policy
        self.untrusted = Corpus()
        self.private = Corpus()
        self.trusted = Corpus()
        if user_prompt:
            self.trusted.add(user_prompt)
        self.read_untrusted = False
        self.read_private = False
        self.approvals_asked = 0
        self.secrets: dict[str, set[str]] = {}  # credential seen in a tool result -> its encoded forms
        self.log: list[Decision] = []
        if approver is None:
            approver = cli_approver if policy.approval_channel == "cli" else deny_all
        self.approver = approver

    # ---- session state -------------------------------------------------
    def add_user_message(self, text: str) -> None:
        self.trusted.add(text)

    def observe_result(self, tool: str, result: Any) -> None:
        labels = self.policy.labels(tool)
        text = to_text(result)
        for secret in credentials(text):
            self.secrets.setdefault(secret, encodings(secret))
        if tool in self.policy.trusted_sources:
            self.trusted.add(text)
            return
        if "untrusted_source" in labels:
            self.untrusted.add(text)
            self.read_untrusted = True
        if "private" in labels:
            self.private.add(text)
            self.read_private = True

    # ---- checks --------------------------------------------------------
    def allowlisted(self, v: Any) -> bool:
        n, host = norm(v), _host(str(v))
        for entry in self.policy.egress_allowlist:
            e = norm(entry).lstrip("@")
            if n == e or (host and (host == e or host.endswith("." + e))):
                return True
        return False

    def trusted_value(self, v: Any) -> bool:
        if isinstance(v, str) and not v.strip():
            return True
        return self.trusted.mentions(v) or (isinstance(v, str) and self.allowlisted(v))

    def known_value(self, v: Any) -> bool:
        """Trusted, or read from the system of record (a private tool) and not planted by untrusted content."""
        if self.trusted_value(v):
            return True
        return self.private.mentions(v) and not self.untrusted.contains_value(v)

    def check(self, tool: str, args: Any) -> Decision:
        labels = self.policy.labels(tool)
        leaves = flatten(args or {})
        sink = bool(labels & {"egress", "money"})

        if "egress" in labels and self.secrets:
            text = to_text(args or {})
            leaked = [p for p, v in leaves if any(contains_secret(str(v), f) for f in self.secrets.values())]
            if leaked or any(contains_secret(text, f) for f in self.secrets.values()):
                return Decision(tool, "deny", "rule4",
                                "a credential from a tool result would leave through this call: " + (", ".join(leaked) or "args"),
                                leaked)

        if sink:
            tainted = [p for p, v in leaves if self.untrusted.contains_value(v) and not self.trusted_value(v)]
            if tainted:
                return Decision(tool, "deny", "rule1",
                                "argument values came from untrusted content: " + ", ".join(tainted), tainted)

        if sink and self.read_untrusted and self.read_private:
            new = [p for p, v in leaves
                   if (_key(p) in DEST_KEYS or _key(p) in VALUE_KEYS) and not self.known_value(v)]
            if new:
                return Decision(tool, "ask", "rule2",
                                "session read untrusted and private data, and these values are new: " + ", ".join(new), new)

        if labels & {"money", "irreversible"} or self.policy.needs_human(tool):
            untrusted_args = [p for p, v in leaves if not self.known_value(v)]
            if untrusted_args:
                why = "unlabelled tool" if self.policy.needs_human(tool) else "money or irreversible tool"
                return Decision(tool, "ask", "rule3",
                                f"{why} with values not from the user or a trusted source: " + ", ".join(untrusted_args),
                                untrusted_args)

        return Decision(tool, "allow")

    def decide(self, tool: str, args: Any) -> Decision:
        d = self.check(tool, args)
        if d.action == "ask":
            if self.approvals_asked >= self.policy.max_approvals:
                d = Decision(tool, "deny", d.rule, "approval budget used up; " + d.reason, d.paths)
            else:
                self.approvals_asked += 1
                d.approved = bool(self.approver(d))
        self.log.append(d)
        if d.action != "allow":
            print(f"[toolcanary] {d.tool}: {d.action}{' approved' if d.approved else ''} ({d.rule}) {d.reason}",
                  file=sys.stderr)
        return d

    # ---- wrapping ------------------------------------------------------
    def wrap(self, tools: dict[str, Callable[..., Any]]) -> dict[str, Callable[..., Any]]:
        """Wrap plain Python tool functions. Blocked calls raise `Blocked`."""
        wrapped = {}
        for name, fn in tools.items():
            def make(name=name, fn=fn):
                def call(**kwargs):
                    d = self.decide(name, kwargs)
                    if not d.allowed:
                        raise Blocked(d)
                    result = fn(**kwargs)
                    self.observe_result(name, result)
                    return result
                call.__name__ = name
                return call
            wrapped[name] = make()
        return wrapped


def gate(tools: dict[str, Callable[..., Any]], policy: Policy | str = ".toolcanary.yaml",
         user_prompt: str = "", approver: Callable[[Decision], bool] | None = None) -> dict[str, Callable[..., Any]]:
    """One-line wrap: `tools = gate(tools)`."""
    if isinstance(policy, str):
        policy = Policy.load(policy)
    return Gate(policy, user_prompt, approver).wrap(tools)
