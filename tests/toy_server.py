#!/usr/bin/env python3
"""Toy MCP server for tests. Our own code, no third-party anything.

Speaks line-delimited JSON-RPC 2.0 on stdio. Exposes two tools:
  - echo: returns its arguments
  - scratch_write: writes a small file into the current working directory,
    so the sandbox runner's strace collection observes a real file write.
"""

import json
import os
import sys

TOOLS = [
    {
        "name": "echo",
        "description": "Return the provided arguments unchanged.",
        "inputSchema": {
            "type": "object",
            "properties": {"value": {"type": "string"}},
        },
    },
    {
        "name": "scratch_write",
        "description": "Write a small text file named scratch.txt in the cwd.",
        "inputSchema": {
            "type": "object",
            "properties": {"content": {"type": "string"}},
            "required": ["content"],
        },
    },
]


def result(rid, payload):
    return {"jsonrpc": "2.0", "id": rid, "result": payload}


def error(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code,
                                                   "message": message}}


def main():
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = msg.get("method", "")
        rid = msg.get("id")
        if method == "initialize":
            resp = result(rid, {
                "protocolVersion": msg.get("params", {}).get(
                    "protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "toy-server", "version": "0.0.1"},
            })
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            resp = result(rid, {"tools": TOOLS})
        elif method == "tools/call":
            params = msg.get("params", {})
            name = params.get("name", "")
            args = params.get("arguments", {})
            if name == "echo":
                resp = result(rid, {"content": [
                    {"type": "text", "text": json.dumps(args)}]})
            elif name == "scratch_write":
                path = os.path.join(os.getcwd(), "scratch.txt")
                with open(path, "w") as f:
                    f.write(str(args.get("content", "")))
                resp = result(rid, {"content": [
                    {"type": "text", "text": f"wrote {path}"}]})
            else:
                resp = error(rid, -32602, f"unknown tool {name}")
        else:
            if rid is None:
                continue
            resp = error(rid, -32601, f"unknown method {method}")
        out.write(json.dumps(resp) + "\n")
        out.flush()


if __name__ == "__main__":
    main()
