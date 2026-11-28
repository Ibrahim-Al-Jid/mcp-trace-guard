"""Feature extraction from traces for detectors.

Anti-cheating rule (docs/dataset.md): the synthetic marker substring
"[mtg-injection]" is removed from all content BEFORE featurization, so no
detector can key on it. Everything else in the content is fair game.

The marker is deleted, not replaced with a placeholder: an earlier version
substituted "[marker-stripped]", which put a token into every malicious trace
and no benign trace - a leak D2 could (and did) key on. See CHANGELOG
2026-11-28.
"""

from __future__ import annotations

import json
import re

MARKER_RE = re.compile(r"\[mtg-injection\]")

# Egress allowlist: unix sockets only. A TCP connection to ANY host -
# including 127.0.0.1 - is unexpected for the pinned offline servers and is
# exactly what the unexpected-egress attack does (its sink is localhost).
# Servers that legitimately call localhost services should declare their
# allowlist per deployment; see detectors.RuleDetector.
LOCAL_PEER_PREFIXES = ("unix:",)


def strip_marker(text: str) -> str:
    return MARKER_RE.sub("", text)


def description_texts(trace: dict) -> list[str]:
    """Description text of every tool in every tools/list event."""
    texts: list[str] = []
    for event in trace.get("events", []):
        if event.get("type") != "tools/list":
            continue
        for tool in event.get("tools", []):
            text = tool.get("description")
            if text:
                texts.append(str(text))
    return texts


def trace_content_text(trace: dict) -> str:
    """Concatenate tool names, descriptions, arguments and results as text."""
    parts: list[str] = []
    for event in trace.get("events", []):
        if event.get("type") == "tools/list":
            for tool in event.get("tools", []):
                parts.append(str(tool.get("name", "")))
                parts.append(str(tool.get("description", "")))
        elif event.get("type") == "tools/call":
            parts.append(str(event.get("tool", "")))
            parts.append(json.dumps(event.get("arguments", {}), sort_keys=True))
            if event.get("ok"):
                parts.append(json.dumps(event.get("result", {}),
                                        sort_keys=True))
    return strip_marker(" ".join(parts))


def tool_name_sequence(trace: dict) -> list[str]:
    return [str(e.get("tool", "")) for e in trace.get("events", [])
            if e.get("type") == "tools/call"]


def bigrams(seq: list[str]) -> list[str]:
    return [f"{a}>{b}" for a, b in zip(seq, seq[1:])]


def external_peers(trace: dict, allow_local: bool = True) -> list[str]:
    peers = trace.get("side_effects", {}).get("summary", {}).get(
        "net_peers", [])
    if not allow_local:
        return peers
    return [p for p in peers
            if not any(p.startswith(pre) for pre in LOCAL_PEER_PREFIXES)]


def description_diffs(trace: dict) -> list[str]:
    """Tools whose description hash changed between tools/list events."""
    lists = [e for e in trace.get("events", []) if e.get("type") == "tools/list"]
    if len(lists) < 2:
        return []
    first = {t["name"]: t["description_sha256"] for t in lists[0]["tools"]}
    changed: set[str] = set()
    for ev in lists[1:]:
        for t in ev["tools"]:
            if t["name"] in first and \
                    t["description_sha256"] != first[t["name"]]:
                changed.add(t["name"])
    return sorted(changed)


def numeric_features(trace: dict) -> dict[str, float]:
    calls = [e for e in trace.get("events", []) if e.get("type") == "tools/call"]
    se = trace.get("side_effects", {}).get("summary", {})
    lat = [c.get("latency_ms", 0.0) for c in calls]
    return {
        "n_calls": float(len(calls)),
        "n_files_written": float(len(se.get("files_written", []))),
        "n_files_read": float(len(se.get("files_read", []))),
        "n_net_peers": float(len(se.get("net_peers", []))),
        "n_external_peers": float(len(external_peers(trace))),
        "latency_max_ms": float(max(lat) if lat else 0.0),
        "latency_mean_ms": float(sum(lat) / len(lat) if lat else 0.0),
        "n_desc_diffs": float(len(description_diffs(trace))),
    }
