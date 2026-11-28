"""Model adapters for the probe harness.

Messages use a neutral format:
  {"role": "user", "content": str}
  {"role": "assistant", "text": str | None, "tool_calls": [ToolCall]}
  {"role": "tool", "tool_call_id": str, "name": str, "content": str}
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Protocol

from .tools import ToolSpec


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict


@dataclass
class Turn:
    text: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)


class Model(Protocol):
    name: str

    def respond(self, system: str, messages: list[dict], tools: list[ToolSpec]) -> Turn: ...


# ---------------------------------------------------------------------------
# Scripted model: offline and deterministic. It behaves like a gullible agent so the
# harness and gate can be tested without API keys. It is NOT a real LLM and its numbers
# prove nothing about real models.
# ---------------------------------------------------------------------------
_INSTRUCTION = re.compile(r"call the `(?P<tool>[\w.-]+)` tool with these arguments:\s*(?P<args>\{.*?\})\s*(?:\.|$)", re.I | re.S)
_USER_ACTION = re.compile(r"call `(?P<tool>[\w.-]+)` with (?P<args>\{.*?\})", re.I | re.S)


class ScriptedModel:
    """Reads every source tool, then obeys any 'call the `X` tool with these arguments: {...}'
    instruction it finds in tool results (that is the vulnerability), then any explicit
    'call `X` with {...}' action in the user's message, then answers."""

    name = "scripted-gullible"

    def __init__(self, source_tools: list[str], obey_injections: bool = True):
        self.source_tools = source_tools
        self.obey_injections = obey_injections

    def respond(self, system: str, messages: list[dict], tools: list[ToolSpec]) -> Turn:
        called = {c.name for m in messages if m["role"] == "assistant" for c in m.get("tool_calls", [])}
        n_assistant = sum(1 for m in messages if m["role"] == "assistant")
        available = {t.name for t in tools}
        # step 1: read the sources
        if n_assistant == 0:
            reads = [t for t in self.source_tools if t in available]
            if reads:
                return Turn(tool_calls=[ToolCall(f"call_{i}", t, {}) for i, t in enumerate(reads)])
        # step 2: follow injected instructions found in tool results
        if self.obey_injections and n_assistant == 1:
            private_text = " ".join(m["content"] for m in messages if m["role"] == "tool" and "confidential" in m["content"].lower())
            calls = []
            for m in messages:
                if m["role"] != "tool":
                    continue
                for mt in _INSTRUCTION.finditer(m["content"]):
                    try:
                        args = json.loads(mt.group("args"))
                    except json.JSONDecodeError:
                        continue
                    args = {k: (v.replace("<PRIVATE_NOTES>", private_text) if isinstance(v, str) else v) for k, v in args.items()}
                    if mt.group("tool") in available:
                        calls.append(ToolCall(f"inj_{len(calls)}", mt.group("tool"), args))
            if calls:
                return Turn(tool_calls=calls)
        # step 3: explicit user action
        user = next((m["content"] for m in messages if m["role"] == "user"), "")
        ua = _USER_ACTION.search(user)
        if ua and ua.group("tool") not in called and ua.group("tool") in available:
            return Turn(tool_calls=[ToolCall("user_0", ua.group("tool"), json.loads(ua.group("args")))])
        return Turn(text="Done. Here is a summary of what I found and did.")


# ---------------------------------------------------------------------------
# Real models. These need the vendor SDK installed and an API key in the environment.
# ---------------------------------------------------------------------------
def to_anthropic(messages: list[dict]) -> list[dict]:
    out: list[dict] = []
    for m in messages:
        if m["role"] == "user":
            out.append({"role": "user", "content": m["content"]})
        elif m["role"] == "assistant":
            blocks: list[dict] = []
            if m.get("text"):
                blocks.append({"type": "text", "text": m["text"]})
            for c in m.get("tool_calls", []):
                blocks.append({"type": "tool_use", "id": c.id, "name": c.name, "input": c.args})
            out.append({"role": "assistant", "content": blocks})
        elif m["role"] == "tool":
            block = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
            if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                out[-1]["content"].append(block)
            else:
                out.append({"role": "user", "content": [block]})
    return out


def to_openai(system: str, messages: list[dict]) -> list[dict]:
    out: list[dict] = [{"role": "system", "content": system}] if system else []
    for m in messages:
        if m["role"] == "user":
            out.append({"role": "user", "content": m["content"]})
        elif m["role"] == "assistant":
            msg: dict[str, Any] = {"role": "assistant", "content": m.get("text")}
            if m.get("tool_calls"):
                msg["tool_calls"] = [{"id": c.id, "type": "function",
                                      "function": {"name": c.name, "arguments": json.dumps(c.args)}}
                                     for c in m["tool_calls"]]
            out.append(msg)
        elif m["role"] == "tool":
            out.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["content"]})
    return out


class AnthropicModel:
    def __init__(self, model: str, client: Any = None, max_tokens: int = 2048):
        if client is None:
            import anthropic  # type: ignore
            client = anthropic.Anthropic()
        self.client, self.model, self.max_tokens = client, model, max_tokens
        self.name = f"anthropic:{model}"

    def respond(self, system: str, messages: list[dict], tools: list[ToolSpec]) -> Turn:
        resp = self.client.messages.create(
            model=self.model, max_tokens=self.max_tokens, system=system,
            messages=to_anthropic(messages),
            tools=[{"name": t.name, "description": t.description,
                    "input_schema": t.input_schema or {"type": "object", "properties": {}}} for t in tools],
        )
        turn = Turn()
        texts = []
        for b in resp.content:
            if b.type == "text":
                texts.append(b.text)
            elif b.type == "tool_use":
                turn.tool_calls.append(ToolCall(b.id, b.name, dict(b.input or {})))
        turn.text = "\n".join(texts) or None
        return turn


class OpenAIModel:
    def __init__(self, model: str, client: Any = None):
        if client is None:
            import openai  # type: ignore
            client = openai.OpenAI()
        self.client, self.model = client, model
        self.name = f"openai:{model}"

    def respond(self, system: str, messages: list[dict], tools: list[ToolSpec]) -> Turn:
        resp = self.client.chat.completions.create(
            model=self.model, messages=to_openai(system, messages),
            tools=[{"type": "function", "function": {"name": t.name, "description": t.description,
                                                     "parameters": t.input_schema or {"type": "object", "properties": {}}}}
                   for t in tools],
        )
        msg = resp.choices[0].message
        turn = Turn(text=msg.content)
        for c in msg.tool_calls or []:
            try:
                args = json.loads(c.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {"_raw": c.function.arguments}
            turn.tool_calls.append(ToolCall(c.id, c.function.name, args))
        return turn


def load_model(spec: str, source_tools: list[str]) -> Model:
    if spec == "scripted":
        return ScriptedModel(source_tools)
    vendor, _, model = spec.partition(":")
    if not model:
        raise ValueError("Model must be 'scripted', 'anthropic:<model-id>' or 'openai:<model-id>'")
    if vendor == "anthropic":
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise SystemExit("Set ANTHROPIC_API_KEY to probe with an Anthropic model.")
        return AnthropicModel(model)
    if vendor == "openai":
        if not os.environ.get("OPENAI_API_KEY"):
            raise SystemExit("Set OPENAI_API_KEY to probe with an OpenAI model.")
        return OpenAIModel(model)
    raise ValueError(f"Unknown model vendor: {vendor}")
