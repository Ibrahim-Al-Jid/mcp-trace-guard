"""Execution backends for the sandbox runner.

process backend (default):
  Runs the server directly on the host under strace, with a private HOME and a
  scrubbed environment (no inherited credentials). File and network activity is
  recorded from syscalls. Isolation is WEAK: the server runs as the same user
  and could in principle touch anything that user can. Use only with pinned,
  reviewed servers, per the PLAN risk note (local only, no real credentials).

docker backend (EXPERIMENTAL):
  Runs the server in a container with --network none by default and strace
  inside the container. Stronger isolation, but Docker is not available in the
  current development sandbox, so this backend is implemented but NOT exercised
  here. Its status is recorded in every trace it produces as "experimental".
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Optional

STRACE_TRACE_SPEC = ("%file,network,execve,unlink,unlinkat,"
                     "rename,renameat,renameat2,mkdir,mkdirat,rmdir")


@dataclass
class BackendLaunch:
    """How to start the server and where its syscall log will land."""
    argv: list[str]
    env: dict
    cwd: str
    strace_log: Optional[str]
    workdir: str          # private scratch dir, deleted by caller when done
    backend_name: str
    notes: str = ""


def _scrubbed_env(workdir: str) -> dict:
    """Minimal environment: no AWS/GitHub/API credentials leak into servers."""
    env = {
        "PATH": os.path.expanduser("~/.local/bin") + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": workdir,
        "TMPDIR": workdir,
        "LANG": "C.UTF-8",
        "NODE_ENV": "production",
        # Persistent npm cache so pinned npx servers install once across runs
        # instead of re-downloading into every fresh scratch HOME. Without
        # this, each run's network log is dominated by registry downloads.
        "npm_config_cache": os.path.expanduser("~/.npm"),
    }
    return env


def launch_process_backend(server_argv: list[str],
                           scratch: Optional[str] = None) -> BackendLaunch:
    """Wrap the server command in strace with a private scratch HOME."""
    if shutil.which("strace") is None:
        raise RuntimeError("strace not found; process backend unavailable")
    workdir = scratch or tempfile.mkdtemp(prefix="mtg-sbx-")
    os.makedirs(workdir, exist_ok=True)
    strace_log = os.path.join(workdir, "strace.log")
    argv = [
        "strace", "-f", "-ttt", "-yy", "-s", "256",
        "-o", strace_log,
        "-e", f"trace={STRACE_TRACE_SPEC}",
        *server_argv,
    ]
    return BackendLaunch(
        argv=argv,
        env=_scrubbed_env(workdir),
        cwd=workdir,
        strace_log=strace_log,
        workdir=workdir,
        backend_name="process",
        notes=("Host process under strace; weak isolation; "
               "no credentials in environment."),
    )


def launch_docker_backend(image: str, server_argv: list[str],
                          network: str = "none",
                          scratch: Optional[str] = None) -> BackendLaunch:
    """Build the docker invocation. EXPERIMENTAL: untested, no Docker here."""
    if shutil.which("docker") is None:
        raise RuntimeError(
            "docker not found; the docker backend is EXPERIMENTAL and has not "
            "been exercised in this development environment")
    workdir = scratch or tempfile.mkdtemp(prefix="mtg-sbx-")
    os.makedirs(workdir, exist_ok=True)
    strace_log = "/work/strace.log"  # inside container; workdir is bind-mounted
    argv = [
        "docker", "run", "--rm", "-i",
        "--network", network,
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid",
        "-v", f"{workdir}:/work:rw",
        "-w", "/work",
        image,
        "strace", "-f", "-ttt", "-yy", "-s", "256",
        "-o", strace_log,
        "-e", f"trace={STRACE_TRACE_SPEC}",
        *server_argv,
    ]
    return BackendLaunch(
        argv=argv,
        env=_scrubbed_env(workdir),
        cwd=workdir,
        strace_log=os.path.join(workdir, "strace.log"),
        workdir=workdir,
        backend_name="docker",
        notes="EXPERIMENTAL: implemented but not exercised (no Docker in dev sandbox).",
    )
