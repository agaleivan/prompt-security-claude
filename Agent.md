# Prompt Security

Agent guide for this Claude Code plugin. It checks text, tool results, and project files for prompt injection and secret-shaped strings. Human usage is in [README.md](README.md). The component diagram is [diagram.md](diagram.md).

## What this repository is

A Claude Code plugin and a local stdio MCP server. The tools are `check_text`, `check_tool_result`, and `check_file`. Each one returns `allow`, `warn`, or `block` plus rule ids. The skill `skills/check-untrusted/SKILL.md` tells the agent when to call them. The manifest is `.claude-plugin/plugin.json`, and `.mcp.json` launches `server.py` with `uv`.

High-confidence injection phrases and secret shapes block. A quoted secret assignment warns. Empty input, oversized input, and a path that leaves the root block. The root is `LOCAL_CHECK_ROOT`, then `CLAUDE_PROJECT_DIR`, then the process working directory.

## What this repository must not do

- Do not import packages other than this project and `mcp`.
- Do not open a socket, PostgreSQL, or SQLite.
- Do not store prompts, tool arguments, file paths, matched text, secrets, or conversation text.
- Do not return the checked text or the file path in a tool result.
- Do not serve this process on a network transport. The server speaks stdio.
- Do not add an account, a token, a tier, or a hosted upload.
- Do not generate exploit steps, payloads, or attack procedures.
- Do not download feeds or call a scanner in another repository.
- Tests stay offline. They use fixture strings and temporary files.

## How to run it

Python 3.12. The only runtime dependency is `mcp`. Development dependencies are declared in `pyproject.toml`. Run the commands from the repository root.

```bash
uv sync --extra dev --python 3.12
source .venv/bin/activate
pytest
```

Activate `.venv` before running Python or pytest. Coverage of `local_check` fails under 80 percent.

Claude Code starts the server from `.mcp.json`. The command is `uv run` with `--frozen` against `uv.lock`, and the script is `server.py`. File checks use `CLAUDE_PROJECT_DIR` unless `LOCAL_CHECK_ROOT` is set.
