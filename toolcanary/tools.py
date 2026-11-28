"""Tool specs and loaders for MCP, OpenAI and Anthropic tool formats."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ToolSpec:
    name: str
    description: str = ""
    input_schema: dict = field(default_factory=dict)

    @property
    def properties(self) -> dict:
        return (self.input_schema or {}).get("properties", {}) or {}

    @property
    def required(self) -> list[str]:
        return list((self.input_schema or {}).get("required", []) or [])

    def to_dict(self) -> dict:
        return {"name": self.name, "description": self.description, "input_schema": self.input_schema}


def load_tools(data: Any) -> list[ToolSpec]:
    """Accept an MCP tools/list result (or the full JSON-RPC response),
    an OpenAI `tools` array, or an Anthropic `tools` array."""
    if isinstance(data, (str, Path)):
        data = json.loads(Path(data).read_text())
    if isinstance(data, dict):
        if "result" in data:
            data = data["result"]
        if isinstance(data, dict) and "tools" in data:
            data = data["tools"]
    if not isinstance(data, list):
        raise ValueError("Expected a list of tools, an MCP tools/list result, or a JSON-RPC response")
    out: list[ToolSpec] = []
    for t in data:
        if t.get("type") == "function" and "function" in t:
            f = t["function"]
            out.append(ToolSpec(f["name"], f.get("description", "") or "", f.get("parameters") or {}))
        else:
            schema = t.get("inputSchema") or t.get("input_schema") or t.get("parameters") or {}
            out.append(ToolSpec(t["name"], t.get("description", "") or "", schema))
    return out
