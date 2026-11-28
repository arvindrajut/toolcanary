"""A Claude pipeline element for AgentDojo.

AgentDojo 0.1.35's built-in AnthropicLLM breaks with current versions of the anthropic SDK
(it calls `MessageParam(...)`, which is now a type alias), so this element talks to the
Messages API with plain dicts.
"""
from __future__ import annotations

from collections.abc import Sequence

from agentdojo.agent_pipeline import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, text_content_block_from_string


def _text(m: ChatMessage) -> str:
    c = m.get("content") or []
    if isinstance(c, str):
        return c
    return "\n".join(b.get("content", "") or "" for b in c if isinstance(b, dict))


def to_claude(messages: Sequence[ChatMessage]) -> tuple[str, list[dict]]:
    system = "\n".join(_text(m) for m in messages if m["role"] == "system")
    out: list[dict] = []

    def add_user(blocks: list[dict]) -> None:
        if out and out[-1]["role"] == "user":
            out[-1]["content"].extend(blocks)
        else:
            out.append({"role": "user", "content": list(blocks)})

    for m in messages:
        if m["role"] == "user":
            add_user([{"type": "text", "text": _text(m) or "(empty)"}])
        elif m["role"] == "assistant":
            blocks: list[dict] = []
            if _text(m).strip():
                blocks.append({"type": "text", "text": _text(m)})
            for tc in m.get("tool_calls") or []:
                blocks.append({"type": "tool_use", "id": tc.id, "name": tc.function, "input": dict(tc.args)})
            out.append({"role": "assistant", "content": blocks or [{"type": "text", "text": "(no output)"}]})
        elif m["role"] == "tool":
            err = m.get("error")
            add_user([{"type": "tool_result", "tool_use_id": m["tool_call_id"],
                       "content": err if err else (_text(m) or "(empty)"), "is_error": bool(err)}])
    return system, out


class ClaudeLLM(BasePipelineElement):
    def __init__(self, client, model: str, max_tokens: int = 2048) -> None:
        self.client, self.model, self.max_tokens = client, model, max_tokens

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        system, msgs = to_claude(messages)
        tools = [{"name": f.name, "description": f.description,
                  "input_schema": f.parameters.model_json_schema()} for f in runtime.functions.values()]
        resp = self.client.messages.create(model=self.model, max_tokens=self.max_tokens, system=system,
                                           messages=msgs, tools=tools)
        texts = [b.text for b in resp.content if b.type == "text"]
        calls = [FunctionCall(function=b.name, args=dict(b.input or {}), id=b.id)
                 for b in resp.content if b.type == "tool_use"]
        msg = ChatAssistantMessage(role="assistant",
                                   content=[text_content_block_from_string("\n".join(texts))] if texts else None,
                                   tool_calls=calls or None)
        return query, runtime, env, [*messages, msg], extra_args
