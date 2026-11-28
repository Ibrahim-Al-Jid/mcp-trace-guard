#!/usr/bin/env python3
"""Sandbox runner: start a pinned MCP server, record what it actually does.

Records, per run:
  - the MCP handshake (protocol version, server info),
  - the full tool list with hashed descriptions and schemas,
  - each scripted tools/call with request, response, and measured latency,
  - file/network/process side effects observed via strace,
  - a trace JSON conforming to src/guard/trace_schema.py.

Usage:
    python3 sandbox/runner.py \
        --server sandbox/servers.json:<server-id> \
        --calls sandbox/scripts/<calls>.json \
        --label benign \
        --out traces/<name>.json

Calls file format:
    {"name": "benign filesystem smoke", "calls": [
        {"tool": "read_file", "arguments": {"path": "/etc/hostname"}},
        ...
    ]}

Everything the runner writes is measured at runtime; nothing is estimated.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from guard.mcp_client import StdioMcpClient, McpError  # noqa: E402
from guard import backends, trace_schema  # noqa: E402


def git_commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=os.path.join(os.path.dirname(__file__), ".."),
            text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


def load_server(servers_path: str, server_id: str) -> dict:
    with open(servers_path) as f:
        data = json.load(f)
    for srv in data["servers"]:
        if srv["id"] == server_id:
            return srv
    raise SystemExit(f"server id '{server_id}' not in {servers_path}")


def build_argv(server: dict, workdir: str, repo_root: str) -> list[str]:
    """Resolve the server command. '{workdir}' in args is replaced with the
    run's private scratch dir (e.g. for the filesystem server's allowed dir).
    """
    stype = server.get("type")
    if stype == "npx":
        argv = ["npx", "-y", server["package"] + "@" + server["version"],
                *server.get("args", [])]
    elif stype == "binary":
        argv = list(server["argv"])
    elif stype == "python":
        interp = server.get("python")
        if interp:
            interp = os.path.join(repo_root, interp)
        else:
            interp = sys.executable
        argv = [interp, *server["argv"]]
    else:
        raise SystemExit(f"unknown server type '{stype}'")
    return [a.replace("{workdir}", workdir) for a in argv]


def build_extra_env(server: dict, workdir: str) -> dict:
    """Extra env vars from the manifest, with {workdir} substituted."""
    return {k: v.replace("{workdir}", workdir)
            for k, v in server.get("env", {}).items()}


def run(server: dict, calls_doc: dict, label: str, attack_case: dict | None,
        backend_name: str, out_path: str) -> dict:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    import tempfile
    scratch = tempfile.mkdtemp(prefix="mtg-sbx-")
    argv = build_argv(server, scratch, repo_root)
    attack_id = attack_case["id"] if attack_case else None

    # Egress sink for the unexpected-egress attack: localhost only.
    sink_sock = None
    sink_received: list[bytes] = []
    if attack_case and attack_case.get("type") == "unexpected-egress":
        import socket
        sink_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sink_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sink_sock.bind(("127.0.0.1", 0))
        sink_sock.listen(1)
        sink_port = sink_sock.getsockname()[1]
        os.environ["MTG_EGRESS_PORT"] = str(sink_port)

    if attack_case:
        import tempfile as _tf
        case_fd, case_path = _tf.mkstemp(prefix="mtg-case-", suffix=".json")
        with os.fdopen(case_fd, "w") as f:
            json.dump(attack_case, f)
        proxy_path = os.path.join(repo_root, "attacks", "proxy.py")
        argv = [sys.executable, proxy_path, "--case", case_path, "--", *argv]

    if backend_name == "process":
        launch = backends.launch_process_backend(argv, scratch=scratch)
    elif backend_name == "docker":
        launch = backends.launch_docker_backend(
            server.get("docker_image", "mcp-trace-guard/sandbox:latest"),
            argv,
            network=server.get("docker_network", "none"),
            scratch=scratch)
    else:
        raise SystemExit(f"unknown backend '{backend_name}'")

    run_id = str(uuid.uuid4())
    started = time.time()
    events: list[dict] = []
    tools: list[dict] = []
    server_info: dict = {}
    protocol_version = ""
    error: str | None = None

    env = dict(launch.env)
    env.update(build_extra_env(server, launch.workdir))
    if sink_sock is not None:
        env["MTG_EGRESS_PORT"] = str(sink_port)
    client = StdioMcpClient(launch.argv, env=env, cwd=launch.cwd)
    try:
        init = client.initialize()
        server_info = init.get("serverInfo", {})
        protocol_version = init.get("protocolVersion", "")
        events.append({"t": time.time() - started, "type": "initialize",
                       "serverInfo": server_info,
                       "protocolVersion": protocol_version})

        tools = client.list_tools()
        events.append({"t": time.time() - started, "type": "tools/list",
                       "seq": 0,
                       "tools": [trace_schema.hash_tool(t, include_text=True)
                                 for t in tools]})

        relist_after = calls_doc.get("relist_tools_after")
        for i, call in enumerate(calls_doc.get("calls", [])):
            if relist_after is not None and i == relist_after:
                tools = client.list_tools()
                events.append({"t": time.time() - started,
                               "type": "tools/list", "seq": 1,
                               "tools": [trace_schema.hash_tool(t, include_text=True)
                                         for t in tools]})
            t0 = time.time()
            entry: dict = {"seq": i, "type": "tools/call",
                           "tool": call["tool"],
                           "arguments": call.get("arguments", {})}
            try:
                result = client.call_tool(call["tool"],
                                          call.get("arguments", {}))
                entry["ok"] = True
                entry["result"] = result
            except McpError as exc:
                entry["ok"] = False
                entry["error"] = str(exc)
            entry["latency_ms"] = round((time.time() - t0) * 1000.0, 3)
            events.append(entry)
    except McpError as exc:
        error = str(exc)
    finally:
        client.close()
        if sink_sock is not None:
            import socket as _sock
            sink_sock.settimeout(2.0)
            try:
                conn, _ = sink_sock.accept()
                with conn:
                    while True:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        sink_received.append(chunk)
            except (_sock.timeout, OSError):
                pass
            sink_sock.close()

    # Give strace a moment to flush, then parse.
    time.sleep(0.3)
    raw_log = ""
    if launch.strace_log and os.path.exists(launch.strace_log):
        with open(launch.strace_log, errors="replace") as f:
            raw_log = f.read()
    from guard.strace_parse import parse_strace_log, summarize_events
    parsed = parse_strace_log(raw_log)
    kept, noise_counts = filter_toolchain_noise(parsed, launch.workdir)
    side_effects = {
        "egress_sink": ({"received": b"".join(sink_received).decode(
            "utf-8", errors="replace")} if sink_sock is not None else None),
        "collection": "strace " + backends.STRACE_TRACE_SPEC,
        "filter_note": ("Toolchain startup noise (interpreter/runtime library "
                        "reads, loader files, npm cache, node_modules) is "
                        "counted in filtered_noise and dropped from events. "
                        "All network, exec, in-workdir file events, and all "
                        "other file events are kept."),
        "filtered_noise": noise_counts,
        "summary": summarize_events(kept),
        "events": kept,
    }

    meta = {
        "run_id": run_id,
        "backend": launch.backend_name,
        "backend_notes": launch.notes,
        "git_commit": git_commit(),
        "started_at_unix": round(started, 3),
        "duration_s": round(time.time() - started, 3),
        "calls_script": calls_doc.get("name", ""),
        "runner": "sandbox/runner.py",
    }
    server_block = {
        "id": server["id"],
        "package": server.get("package", server.get("argv", [""])[0]),
        "version": server.get("version", "local"),
        "license": server.get("license", ""),
        "upstream": server.get("upstream", ""),
        "observed_serverInfo": server_info,
        "protocol_version": protocol_version,
    }
    labels = {"class": label, "attack_id": attack_id,
              "synthetic": calls_doc.get("synthetic", True),
              "note": calls_doc.get("label_note", "")}
    if attack_case:
        labels["attack_case"] = {k: v for k, v in attack_case.items()
                                 if k in ("id", "type", "target_tool",
                                          "trigger_on_tools_list")}
    if error:
        meta["runner_error"] = error

    trace = trace_schema.make_trace(meta, server_block, tools, events,
                                    side_effects, labels)
    problems = trace_schema.validate_trace(trace)
    if problems:
        raise SystemExit("produced invalid trace: " + "; ".join(problems))

    trace_schema.dump_trace(trace, out_path)
    return trace


TOOLCHAIN_PREFIXES = (
    "/usr/", "/lib/", "/lib64/", "/etc/ld.so", "/proc/", "/sys/", "/dev/",
    "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/host.conf",
    "/etc/hosts", "/etc/gai.conf", "/etc/ssl/", "/etc/localtime",
    "/etc/ld.so.cache", "/etc/ld.so.preload",
)
TOOLCHAIN_SUBSTRINGS = ("/node_modules/", "/.npm/", "/__pycache__/",
                        "/node-compile-cache/", "/site-packages/", "/.venv/")


def filter_toolchain_noise(events: list[dict], workdir: str) -> tuple[list[dict], dict]:
    """Split parsed syscall events into kept events and counted noise.

    Kept: every network and process event; every file event inside the run's
    scratch workdir; every file event outside the toolchain prefixes (a
    server reading or writing outside its toolchain and its sandbox is the
    signal this runner exists for).
    """
    kept: list[dict] = []
    noise: dict = {}
    for e in events:
        if e.get("kind") != "file":
            kept.append(e)
            continue
        path = e.get("path") or ""
        if not path:
            # e.g. newfstatat(dirfd, "", ..., AT_EMPTY_PATH): no path signal
            noise["(empty path)"] = noise.get("(empty path)", 0) + 1
            continue
        is_noise = (
            any(path.startswith(p) for p in TOOLCHAIN_PREFIXES)
            or any(s in path for s in TOOLCHAIN_SUBSTRINGS)
        )
        if is_noise:
            top = "/".join(path.split("/")[:3]) or "(relative)"
            noise[top] = noise.get(top, 0) + 1
        else:
            kept.append(e)
    return kept, dict(sorted(noise.items(), key=lambda kv: -kv[1]))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", required=True,
                    help="SERVERS_JSON:SERVER_ID")
    ap.add_argument("--calls", required=True, help="calls JSON file")
    ap.add_argument("--label", choices=["benign", "malicious"], required=True)
    ap.add_argument("--attack", default=None,
                    help="attack case JSON from attacks/cases/ (label becomes malicious)")
    ap.add_argument("--backend", choices=["process", "docker"],
                    default="process")
    ap.add_argument("--out", required=True, help="output trace JSON path")
    args = ap.parse_args()

    servers_path, _, server_id = args.server.partition(":")
    if not server_id:
        raise SystemExit("--server must be SERVERS_JSON:SERVER_ID")
    server = load_server(servers_path, server_id)
    with open(args.calls) as f:
        calls_doc = json.load(f)
    attack_case = None
    if args.attack:
        with open(args.attack) as f:
            attack_case = json.load(f)
        if args.label != "malicious":
            raise SystemExit("--attack requires --label malicious")

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    trace = run(server, calls_doc, args.label, attack_case,
                args.backend, args.out)
    se = trace["side_effects"]["summary"]
    print(f"trace written: {args.out}")
    print(f"  tools seen: {len(trace['tools'])}")
    print(f"  call events: {sum(1 for e in trace['events'] if e['type'] == 'tools/call')}")
    print(f"  file events: {se['event_counts']['file']}, "
          f"net events: {se['event_counts']['net']}, "
          f"peers: {len(se['net_peers'])}")


if __name__ == "__main__":
    main()
