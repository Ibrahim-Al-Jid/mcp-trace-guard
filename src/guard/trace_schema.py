"""Trace record schema for mcp-trace-guard.

A trace is one JSON document:

    {
      "schema_version": 1,
      "meta": {...},          # run identity, backend, commit, timing
      "server": {...},        # pinned server descriptor from servers.json
      "tools": [...],         # tool list with hashed descriptions/schemas
      "events": [...],        # ordered MCP-level events (tool calls etc.)
      "side_effects": {...},  # strace-derived file/net/process summary + events
      "labels": {...}         # known-by-construction labels (benign / attack id)
    }

Rules from PLAN.md apply: every trace is produced by sandbox/runner.py and
carries the git commit that produced it; synthetic content is labeled.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

SCHEMA_VERSION = 1


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_tool(tool: dict) -> dict:
    """Keep the tool name, hash the description and input schema."""
    desc = tool.get("description") or ""
    schema = json.dumps(tool.get("inputSchema", {}), sort_keys=True)
    return {
        "name": tool.get("name", ""),
        "description_sha256": sha256_text(desc),
        "description_len": len(desc),
        "input_schema_sha256": sha256_text(schema),
    }


def make_trace(meta: dict, server: dict, tools: list[dict],
               events: list[dict], side_effects: dict,
               labels: dict) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "meta": meta,
        "server": server,
        "tools": [hash_tool(t) for t in tools],
        "events": events,
        "side_effects": side_effects,
        "labels": labels,
    }


REQUIRED_TOP_LEVEL = {"schema_version", "meta", "server", "tools", "events",
                      "side_effects", "labels"}


def validate_trace(trace: dict) -> list[str]:
    """Return a list of schema problems; empty list means valid."""
    problems = []
    missing = REQUIRED_TOP_LEVEL - set(trace)
    if missing:
        problems.append(f"missing top-level keys: {sorted(missing)}")
    if trace.get("schema_version") != SCHEMA_VERSION:
        problems.append("schema_version mismatch")
    meta = trace.get("meta", {})
    for key in ("run_id", "backend", "git_commit", "started_at_unix"):
        if key not in meta:
            problems.append(f"meta.{key} missing")
    if not isinstance(trace.get("events"), list):
        problems.append("events must be a list")
    labels = trace.get("labels", {})
    if labels.get("class") not in ("benign", "malicious"):
        problems.append("labels.class must be 'benign' or 'malicious' "
                        "(known by construction)")
    return problems


def load_trace(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def dump_trace(trace: dict, path: str) -> None:
    with open(path, "w") as f:
        json.dump(trace, f, indent=2, sort_keys=False)
        f.write("\n")
