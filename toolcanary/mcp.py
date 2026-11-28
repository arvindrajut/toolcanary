"""Minimal MCP stdio support: list a server's tools, and run the gate as a proxy in front of it.

MCP over stdio is newline-delimited JSON-RPC 2.0, so the proxy can read each message, check
`tools/call` requests against the gate, and watch the results that come back.
"""
from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import Any

from .gate import Gate
from .policy import Policy

PROTOCOL_VERSION = "2025-06-18"


class StdioClient:
    def __init__(self, cmd: list[str]):
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self._id = 0

    def _send(self, msg: dict) -> None:
        assert self.proc.stdin
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict | None = None) -> Any:
        self._id += 1
        rid = self._id
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        assert self.proc.stdout
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("id") == rid:
                if "error" in msg:
                    raise RuntimeError(f"MCP error on {method}: {msg['error']}")
                return msg.get("result")
        raise RuntimeError(f"MCP server closed before answering {method}")

    def notify(self, method: str, params: dict | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def initialize(self) -> Any:
        res = self.request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                          "clientInfo": {"name": "toolcanary", "version": "0.1.0"}})
        self.notify("notifications/initialized")
        return res

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def list_tools(cmd: list[str]) -> list[dict]:
    client = StdioClient(cmd)
    try:
        client.initialize()
        tools: list[dict] = []
        cursor = None
        while True:
            res = client.request("tools/list", {"cursor": cursor} if cursor else {})
            tools += res.get("tools", [])
            cursor = res.get("nextCursor")
            if not cursor:
                return tools
    finally:
        client.close()


def _result_text(result: Any) -> str:
    if isinstance(result, dict) and isinstance(result.get("content"), list):
        return "\n".join(c.get("text", "") for c in result["content"] if isinstance(c, dict))
    return json.dumps(result)


def run_proxy(cmd: list[str], policy: Policy, stdin=None, stdout=None) -> int:
    """Sit between an MCP client (our stdin and stdout) and the server (a child process)."""
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    gate = Gate(policy)
    server = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    pending: dict[Any, str] = {}
    lock = threading.Lock()
    settled = threading.Condition()  # a tools/call is decided only after earlier results were observed

    def emit(msg: dict) -> None:
        with lock:
            stdout.write(json.dumps(msg) + "\n")
            stdout.flush()

    def server_to_client() -> None:
        assert server.stdout
        for line in server.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            with settled:
                name = pending.get(msg.get("id")) if "id" in msg and "method" not in msg else None
                if name and "result" in msg:
                    gate.observe_result(name, _result_text(msg["result"]))
                if name:
                    pending.pop(msg.get("id"), None)
                    settled.notify_all()
            emit(msg)

    t = threading.Thread(target=server_to_client, daemon=True)
    t.start()
    assert server.stdin
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("method") == "tools/call":
            params = msg.get("params") or {}
            name = params.get("name", "")
            with settled:
                settled.wait_for(lambda: not pending, timeout=30)
                d = gate.decide(name, params.get("arguments") or {})
                if d.allowed:
                    pending[msg.get("id")] = name
            if not d.allowed:
                emit({"jsonrpc": "2.0", "id": msg.get("id"), "result": {
                    "content": [{"type": "text", "text": f"Blocked by toolcanary ({d.rule}): {d.reason}"}],
                    "isError": True}})
                continue
        server.stdin.write(json.dumps(msg) + "\n")
        server.stdin.flush()
    server.stdin.close()
    server.wait()
    t.join(timeout=2)
    return server.returncode or 0
