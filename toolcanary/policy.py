"""The `.toolcanary.yaml` policy file."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .labels import propose_labels
from .tools import ToolSpec

RISKY = {"egress", "money", "irreversible"}


@dataclass
class ToolPolicy:
    labels: set[str] = field(default_factory=set)
    status: str = "proposed"  # proposed | confirmed
    needs_human: bool = False


@dataclass
class Policy:
    tools: dict[str, ToolPolicy] = field(default_factory=dict)
    egress_allowlist: list[str] = field(default_factory=list)
    trusted_sources: list[str] = field(default_factory=list)
    max_approvals: int = 2
    approval_channel: str = "deny"  # deny | cli
    boundary_field: str | None = None

    def labels(self, tool: str) -> set[str]:
        tp = self.tools.get(tool)
        return set(tp.labels) if tp else set()

    def needs_human(self, tool: str) -> bool:
        tp = self.tools.get(tool)
        return tp is None or tp.needs_human or not tp.labels

    def unconfirmed(self) -> list[str]:
        return sorted(n for n, t in self.tools.items() if t.status != "confirmed")

    @classmethod
    def from_tools(cls, tools: list[ToolSpec]) -> "Policy":
        p = cls()
        for t in tools:
            prop = propose_labels(t)
            p.tools[t.name] = ToolPolicy(set(prop.labels), "proposed", prop.needs_human)
        return p

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "tools": {
                n: {"labels": sorted(t.labels), "status": t.status, **({"needs_human": True} if t.needs_human else {})}
                for n, t in sorted(self.tools.items())
            },
            "egress_allowlist": self.egress_allowlist,
            "trusted_sources": self.trusted_sources,
            "approval": {"channel": self.approval_channel, "max_approvals": self.max_approvals},
            "boundary_field": self.boundary_field,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        p = cls()
        for n, t in (d.get("tools") or {}).items():
            p.tools[n] = ToolPolicy(set(t.get("labels") or []), t.get("status", "proposed"), bool(t.get("needs_human")))
        p.egress_allowlist = list(d.get("egress_allowlist") or [])
        p.trusted_sources = list(d.get("trusted_sources") or [])
        appr = d.get("approval") or {}
        p.approval_channel = appr.get("channel", "deny")
        p.max_approvals = int(appr.get("max_approvals", 2))
        p.boundary_field = d.get("boundary_field")
        return p

    def save(self, path: str | Path) -> None:
        header = (
            "# toolcanary policy. Review every tool's labels, then set status: confirmed.\n"
            "# Labels: untrusted_source, private, egress, money, irreversible, write, read.\n"
            "# Changes to this file should need a CODEOWNERS approval.\n"
        )
        Path(path).write_text(header + yaml.safe_dump(self.to_dict(), sort_keys=False))

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        return cls.from_dict(yaml.safe_load(Path(path).read_text()) or {})
