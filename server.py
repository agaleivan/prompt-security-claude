"""Stdio entry point Claude Code starts with uv.

The process working directory is the plugin folder. File checks use
``CLAUDE_PROJECT_DIR`` instead of that folder.
"""

from local_check.mcp_server import main

if __name__ == "__main__":
    main()
