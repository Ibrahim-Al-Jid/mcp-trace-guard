"""Minimal MCP client over stdio (JSON-RPC 2.0).

Implements just enough of the Model Context Protocol for the sandbox runner:
initialize handshake, tools/list, tools/call, resources/list, prompts/list.
No third-party dependencies. Protocol reference:
https://modelcontextprotocol.io (spec version negotiated per server).
"""

from __future__ import annotations

import json
import subprocess
import threading
import queue
from dataclasses import dataclass, field
from typing import Any, Optional

PROTOCOL_VERSION = "2024-11-05"
CLIENT_INFO = {"name": "mcp-trace-guard", "version": "0.1.0"}


class McpError(RuntimeError):
    pass


@dataclass
class JsonRpcMessage:
    raw: dict

    @property
    def is_response(self) -> bool:
        return "id" in self.raw and ("result" in self.raw or "error" in self.raw)


class StdioMcpClient:
    """Speaks MCP to a server subprocess over its stdin/stdout pipes."""

    def __init__(self, argv: list[str], env: Optional[dict] = None,
                 cwd: Optional[str] = None, pass_fds: tuple = (),
                 preexec_fn=None):
        # stdout is read line-delimited (MCP stdio framing); stderr goes to the
        # inherited fd so strace wrappers can use it.
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
            env=env,
            cwd=cwd,
            text=True,
            bufsize=1,
            preexec_fn=preexec_fn,
            pass_fds=pass_fds,
        )
        self._responses: "queue.Queue[JsonRpcMessage]" = queue.Queue()
        self.notifications: list[dict] = []
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        self._next_id = 1
        self.server_info: dict = {}
        self.protocol_version: str = ""

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                # Non-JSON chatter on stdout is a protocol violation but some
                # servers log there; keep it as a synthetic notification.
                self.notifications.append({"_nonjson": line})
                continue
            wrapped = JsonRpcMessage(msg)
            if wrapped.is_response:
                self._responses.put(wrapped)
            else:
                self.notifications.append(msg)

    def request(self, method: str, params: Optional[dict] = None,
                timeout: float = 30.0) -> dict:
        rid = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        try:
            resp = self._responses.get(timeout=timeout)
        except queue.Empty:
            raise McpError(f"timeout waiting for {method} (id={rid})")
        if "error" in resp.raw:
            raise McpError(f"{method} failed: {resp.raw['error']}")
        return resp.raw.get("result", {})

    def notify(self, method: str, params: Optional[dict] = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)

    def _send(self, payload: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    # ---- MCP convenience methods ----

    def initialize(self) -> dict:
        result = self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        })
        self.server_info = result.get("serverInfo", {})
        self.protocol_version = result.get("protocolVersion", "")
        self.notify("notifications/initialized")
        return result

    def list_tools(self) -> list[dict]:
        tools: list[dict] = []
        cursor = None
        while True:
            params = {"cursor": cursor} if cursor else None
            result = self.request("tools/list", params)
            tools.extend(result.get("tools", []))
            cursor = result.get("nextCursor")
            if not cursor:
                return tools

    def call_tool(self, name: str, arguments: dict,
                  timeout: float = 60.0) -> dict:
        return self.request("tools/call",
                            {"name": name, "arguments": arguments},
                            timeout=timeout)

    def list_resources(self) -> list[dict]:
        try:
            return self.request("resources/list").get("resources", [])
        except McpError:
            return []

    def list_prompts(self) -> list[dict]:
        try:
            return self.request("prompts/list").get("prompts", [])
        except McpError:
            return []

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except BrokenPipeError:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
