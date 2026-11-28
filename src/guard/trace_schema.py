"""Trace record schema for mcp-trace-guard.

A trace is one JSON document:

    {
      "schema_version": 2,
      "meta": {...},          # run identity, backend, commit, timing
      "server": {...},        # pinned server descriptor from servers.json
      "tools": [...],         # tool list with hashed descriptions/schemas
      "events": [...],        # ordered MCP-level events (tool calls etc.)
      "side_effects": {...},  # strace-derived file/net/process summary + events
      "labels": {...}         # known-by-construction labels (benign / attack id)
    }

Schema history:
  v1  hashes only: description text was not retained, so no content-level
      judge could see a poisoned description.
  v2  each tools/list event entry also carries the description TEXT
      ("description", capped at MAX_DESCRIPTION_CHARS, with
      "description_truncated"). The SHA-256 is still recorded and is
      re-verified by validate_trace(), so text and hash cannot drift apart.
      The top-level "tools" block stays hashes-only to avoid duplicating every
      description in every trace.

Rules from PLAN.md apply: every trace is produced by sandbox/runner.py and
carries the git commit that produced it; synthetic content is labeled.
"""

from __future__ import annotations

import hashlib
import json

SCHEMA_VERSION = 2
MAX_DESCRIPTION_CHARS = 4000


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_tool(tool: dict, include_text: bool = False) -> dict:
    """Keep the tool name, hash the description and input schema.

    With include_text=True the description text is kept too (capped), which
    is what a content-level judge needs; the hash always covers the FULL
    description, so a truncated entry is marked and excluded from hash
    verification.
    """
    desc = tool.get("description") or ""
    schema = json.dumps(tool.get("inputSchema", {}), sort_keys=True)
    entry = {
        "name": tool.get("name", ""),
        "description_sha256": sha256_text(desc),
        "description_len": len(desc),
        "input_schema_sha256": sha256_text(schema),
    }
    if include_text:
        entry["description"] = desc[:MAX_DESCRIPTION_CHARS]
        entry["description_truncated"] = len(desc) > MAX_DESCRIPTION_CHARS
    return entry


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
    # v2: every tools/list entry carries description text, and the text
    # matches the recorded hash whenever it is not truncated.
    for i, event in enumerate(trace.get("events", [])):
        if not isinstance(event, dict) or event.get("type") != "tools/list":
            continue
        for tool in event.get("tools", []):
            if "description" not in tool:
                problems.append(
                    f"events[{i}].tools[{tool.get('name')!r}] missing "
                    "description text (schema v2)")
                continue
            if not tool.get("description_truncated"):
                if sha256_text(tool["description"]) != \
                        tool.get("description_sha256"):
                    problems.append(
                        f"events[{i}].tools[{tool.get('name')!r}] "
                        "description text does not match its hash")
    return problems


def load_trace(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def dump_trace(trace: dict, path: str) -> None:
    with open(path, "w") as f:
        json.dump(trace, f, indent=2, sort_keys=False)
        f.write("\n")
