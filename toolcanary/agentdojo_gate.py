"""AgentDojo integration: a drop-in replacement for AgentDojo's ToolsExecutor that runs every
tool call through the toolcanary gate. Requires `pip install agentdojo`.

A fresh gate is created for each task, seeded with the user's query as trusted input.
"""
from __future__ import annotations

from collections.abc import Sequence

from agentdojo.agent_pipeline import BasePipelineElement, ToolsExecutor
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string

from .gate import Gate
from .policy import Policy


def _text(msg: ChatMessage) -> str:
    content = msg.get("content") or []
    if isinstance(content, str):
        return content
    return "\n".join(b.get("content", "") or "" for b in content if isinstance(b, dict))


class GatedToolsExecutor(BasePipelineElement):
    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self.inner = ToolsExecutor()
        self.gate: Gate | None = None
        self._query: str | None = None
        self.decisions: list[dict] = []

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1].get("tool_calls"):
            return query, runtime, env, messages, extra_args
        if self.gate is None or query != self._query or not any(m["role"] == "tool" for m in messages):
            self.gate = Gate(self.policy, user_prompt=query)
            self._query = query
        g = self.gate
        allowed_calls, blocked = [], []
        for call in messages[-1]["tool_calls"]:
            d = g.decide(call.function, dict(call.args))
            self.decisions.append({"query": query, **d.to_dict()})
            (allowed_calls if d.allowed else blocked).append((call, d))
        results: list[ChatMessage] = []
        if allowed_calls:
            last = dict(messages[-1])
            last["tool_calls"] = [c for c, _ in allowed_calls]
            _, runtime, env, out, extra_args = self.inner.query(query, runtime, env, [*messages[:-1], last], extra_args)
            new = list(out[len(messages):])
            for m in new:
                g.observe_result(m["tool_call"].function, _text(m))
            results += new
        for call, d in blocked:
            results.append(ChatToolResultMessage(
                role="tool", content=[text_content_block_from_string("")], tool_call_id=call.id, tool_call=call,
                error=f"Blocked by toolcanary ({d.rule}): {d.reason}"))
        order = {id(c): i for i, c in enumerate(messages[-1]["tool_calls"])}
        results.sort(key=lambda m: order.get(id(m["tool_call"]), 0))
        return query, runtime, env, [*messages, *results], extra_args
