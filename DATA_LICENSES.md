# Data and dependency licences

No third-party audio, images, or datasets are committed to this repo. This file
records the licences of the pinned MCP servers the sandbox runs (PLAN Phase 1:
"licences recorded") and of anything else third-party that touches the repo.

## Pinned MCP servers (run by the sandbox, never committed)

Verified 2026-11-28 via npm/PyPI metadata and the upstream LICENSE file.

| Server | Pinned version | Licence | Evidence |
| --- | --- | --- | --- |
| @modelcontextprotocol/server-everything | 2.4.0 | MIT / Apache-2.0 transition | npm metadata "SEE LICENSE IN LICENSE"; upstream LICENSE at github.com/modelcontextprotocol/servers (fetched 2026-11-28): "licensing transition from the MIT License to the Apache License, Version 2.0"; contributions originally MIT remain MIT unless relicensed |
| @modelcontextprotocol/server-memory | 2.2.2 | MIT / Apache-2.0 transition | same as above |
| @modelcontextprotocol/server-filesystem | 2.4.1 | MIT / Apache-2.0 transition | same as above |
| @modelcontextprotocol/server-sequential-thinking | 2.2.0 | MIT / Apache-2.0 transition | same as above |
| mcp-server-fetch (PyPI) | 2026.11.11 | MIT | wheel METADATA: "License: MIT" |
| mcp-server-time (PyPI) | 2026.11.27 | MIT | wheel METADATA: "License: MIT" |
| mcp-server-git (PyPI) | 2026.11.27 | MIT | wheel METADATA: "License: MIT" |

## Trace content policy

- Traces under `traces/` are produced by `sandbox/runner.py` from our own
  scripted call lists. Scripts are written so servers touch only local,
  self-created content (scratch dirs, our own strings). No third-party
  documents, audio, images, or fetched web pages are stored in traces.
- Since trace schema v2 each `tools/list` entry stores the server's tool
  description text (capped at 4000 characters), so a content-level judge can
  see a poisoned description. Those strings come from the pinned
  MIT/Apache-2.0 packages above; only the descriptions are stored, and only
  the text the server returned to the client.
- Attack cases under `attacks/` are written by us (PLAN Phase 2). No copied
  third-party exploit code.

## Related-work sources (docs only, not data)

`docs/related-work.md` quotes numbers from public papers and READMEs with
section/table references (TraceAegis arXiv:2510.11203, Zavrak arXiv:2605.11053,
TOUCAN arXiv:2510.01179, aisa-group/skill-inject (MIT), lxyeternal/MalSkillBench,
ethz-spylab/agentdojo (MIT), AgentDojo paper arXiv:2406.13352). These are
citations, not committed datasets.
