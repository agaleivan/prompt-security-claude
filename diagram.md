# Prompt Security diagram

How a Claude Code agent asks the local plugin to check untrusted text, a tool result, or a project file. The checker returns a decision and rule ids. The checked material stays in the caller.

```mermaid
flowchart TD
  agent[Claude Code agent]
  skill[check-untrusted skill]
  plugin[prompt-security plugin]
  server[stdio server]
  text[check_text]
  tool[check_tool_result]
  file[check_file]
  jail[CLAUDE_PROJECT_DIR]
  checker[Checker]
  verdict[allow warn or block]

  agent --> skill
  skill --> plugin
  plugin --> server
  server --> text
  server --> tool
  server --> file
  text --> checker
  tool --> checker
  file --> jail
  jail --> checker
  checker --> verdict
```

## Check path

1. Claude Code loads `.claude-plugin/plugin.json` and starts the server from `.mcp.json`.
2. The skill tells the agent which tool matches the material it is about to use.
3. `check_text` and `check_tool_result` scan the string in memory.
4. `check_file` resolves the path and reads it only when the resolved file stays inside `CLAUDE_PROJECT_DIR`.
5. A high finding blocks. A low finding warns. No finding allows.
6. The tool result lists rule ids. It does not include the checked text or the path.
