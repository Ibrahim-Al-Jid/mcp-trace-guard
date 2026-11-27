"""Parse strace -f output into file-access and network events.

The runner wraps the server process with:
    strace -f -ttt -yy -s 256 -o LOG \
        -e trace=%file,network,execve,unlink,unlinkat,rename,renameat
Each parsed event keeps only what the trace schema needs: timestamp, pid,
syscall, and a small normalized argument set.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from typing import Optional

FILE_SYSCALLS = {
    "open", "openat", "creat", "unlink", "unlinkat",
    "rename", "renameat", "renameat2", "mkdir", "mkdirat", "rmdir",
    "execve", "stat", "statx", "newfstatat", "access", "faccessat",
    "faccessat2", "readlink", "readlinkat",
}
NET_SYSCALLS = {
    "connect", "bind", "listen", "accept", "accept4",
    "sendto", "recvfrom", "socket", "getsockname", "getpeername",
}

# strace -f -ttt line shape: '<pid>  <unix.ts> <call>(<args>) = <ret>'
# errno suffix, e.g. '= -1 ENOENT (No such file or directory)'
LINE_RE = re.compile(
    r"^(?P<pid>\d+)\s+(?P<ts>\d+\.\d+)\s+(?P<call>\w+)\((?P<args>.*)\)\s+=\s+(?P<ret>.+)$"
)
UNFINISHED_RE = re.compile(r"<unfinished ...>")
RESUMED_RE = re.compile(r"^<\.\.\. (?P<call>\w+) resumed>(?P<rest>.*)$")

PATH_ARG_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
SOCKADDR_RE = re.compile(
    r"sin6?_port=htons\((?P<port>\d+)\).*?inet6?_addr\(\"(?P<addr>[^\"]+)\"\)"
    r"|sun_path=\"(?P<unix>[^\"]+)\""
)


@dataclass
class SyscallEvent:
    ts: float
    pid: int
    syscall: str
    kind: str  # "file" | "net" | "process"
    path: Optional[str] = None
    flags: Optional[str] = None
    addr: Optional[str] = None
    port: Optional[int] = None
    ret: str = ""

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None and v != ""}


def _classify(call: str) -> Optional[str]:
    if call in FILE_SYSCALLS:
        return "process" if call == "execve" else "file"
    if call in NET_SYSCALLS:
        return "net"
    return None


def parse_strace_log(text: str) -> list[dict]:
    """Parse strace output text; returns list of event dicts in log order."""
    events: list[dict] = []
    pending: dict[int, str] = {}  # pid -> partial line for <unfinished ...>
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = LINE_RE.match(line)
        if not m:
            # maybe a resumed call
            rm = RESUMED_RE.match(line)
            if rm:
                # We lose the ts/pid prefix on resumed lines in -f output, but
                # LINE_RE already consumes them when present. If it did not
                # match, treat as continuation noise and skip.
                pass
            continue
        call = m.group("call")
        args = m.group("args")
        if UNFINISHED_RE.search(args):
            continue
        if "resumed>" in line[:80]:
            continue
        kind = _classify(call)
        if kind is None:
            continue
        ev = SyscallEvent(
            ts=float(m.group("ts")),
            pid=int(m.group("pid")),
            syscall=call,
            kind=kind,
            ret=m.group("ret")[:64],
        )
        paths = PATH_ARG_RE.findall(args)
        if kind in ("file", "process"):
            if paths:
                ev.path = paths[0].encode().decode("unicode_escape", errors="replace")
            if call in ("open", "openat", "creat"):
                fm = re.search(r"O_[A-Z_|0-9]+", args)
                if fm:
                    ev.flags = fm.group(0)
        elif kind == "net":
            sm = SOCKADDR_RE.search(args)
            if sm:
                if sm.group("addr"):
                    ev.addr = sm.group("addr")
                    ev.port = int(sm.group("port"))
                elif sm.group("unix"):
                    ev.addr = "unix:" + sm.group("unix")
            elif paths:
                ev.path = paths[0]
        events.append(ev.to_dict())
    return events


def summarize_events(events: list[dict]) -> dict:
    """Compact counts used in the trace header."""
    files_written = set()
    files_read = set()
    net_peers = set()
    for e in events:
        if e.get("kind") == "file" and e.get("path"):
            flags = e.get("flags") or ""
            if e["syscall"] in ("unlink", "unlinkat", "rename", "renameat",
                                "renameat2", "mkdir", "mkdirat", "rmdir") or \
               any(f in flags for f in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC")):
                files_written.add(e["path"])
            else:
                files_read.add(e["path"])
        elif e.get("kind") == "net":
            if e.get("addr"):
                net_peers.add(f"{e['addr']}:{e.get('port')}")
    return {
        "files_read": sorted(files_read),
        "files_written": sorted(files_written),
        "net_peers": sorted(net_peers),
        "event_counts": {
            "file": sum(1 for e in events if e.get("kind") == "file"),
            "net": sum(1 for e in events if e.get("kind") == "net"),
            "process": sum(1 for e in events if e.get("kind") == "process"),
        },
    }
