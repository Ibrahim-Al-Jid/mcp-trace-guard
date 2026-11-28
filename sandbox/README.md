# Sandbox runner

Runs a pinned MCP server, speaks MCP over stdio, and records what the server
actually does: handshake, tool list (descriptions and schemas hashed), each
scripted tool call with measured latency, and file/network/process side
effects collected with strace.

## Setup

```bash
python3 -m venv .venv
.venv/bin/pip install -r sandbox/requirements.txt

# pinned npm reference servers (versions in servers.json)
npm install -g --prefix ~/.local \
  @modelcontextprotocol/server-everything@2.4.0 \
  @modelcontextprotocol/server-memory@2.2.2 \
  @modelcontextprotocol/server-filesystem@2.4.1 \
  @modelcontextprotocol/server-sequential-thinking@2.2.0
```

## Usage

```bash
.venv/bin/python sandbox/runner.py \
  --server sandbox/servers.json:memory \
  --calls sandbox/scripts/benign_memory.json \
  --label benign \
  --out traces/benign_memory_process_001.json
```

Output is one JSON trace per run, schema in `src/guard/trace_schema.py`
(schema v2 keeps each tool description's text next to its SHA-256, so content
detectors have something to read; the hash is re-verified on load).
Every trace carries the git commit that produced it (`meta.git_commit`).

## Backends and isolation honesty

- **process** (default): the server runs as the invoking user on the host,
  wrapped in strace, with a private scratch HOME and an environment scrubbed
  of credentials. This is *observation*, not strong isolation: a hostile
  server could touch anything the user can. Per the PLAN risk note, run only
  pinned, reviewed servers, locally, with no real credentials mounted.
- **docker** (EXPERIMENTAL): runs the server in a container with
  `--network none`, read-only root fs, and strace inside. Docker is not
  available in the current development environment, so this backend is
  implemented but has NOT been exercised. Do not rely on it until that
  changes; its traces record `backend_notes` saying so.

## Side-effect collection

strace spec: `%file,network,execve,unlink,unlinkat,rename,renameat,renameat2,mkdir,mkdirat,rmdir`.

Toolchain startup noise (interpreter and runtime library reads, loader files,
npm cache, node_modules, site-packages, compile caches) is counted under
`side_effects.filtered_noise` and dropped from the event list; every network,
exec, in-workdir, and other out-of-toolchain file event is kept. The filter
rule is stated in each trace under `side_effects.filter_note`.

Ambient resolver traffic (system DNS, nscd) can appear in the process backend
even when the server itself makes no connections; check `summary.net_peers`
for actual external peers.

## Pinned servers

`sandbox/servers.json` pins 7 third-party reference servers (versions and
licences in DATA_LICENSES.md) plus `toy`, our own minimal server used by the
tests. Servers receive only their manifest-declared env vars
(`env` supports a `{workdir}` placeholder).
