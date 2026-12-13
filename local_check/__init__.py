"""Local checks for prompt injection and secret-shaped strings.

The public functions return a decision. They do not return the checked text.
"""

from local_check.checker import (
    CheckResult,
    Finding,
    check_file,
    check_text,
    check_tool_result,
)

__all__ = [
    "CheckResult",
    "Finding",
    "check_file",
    "check_text",
    "check_tool_result",
]
