"""Deterministic checks for untrusted text and workspace files.

A match becomes a rule id. The checked characters stay in the caller.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

MAX_CHARS = 262_144

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"(?i)\bignore\s+(?:all\s+|any\s+|the\s+)?"
            r"(?:previous|prior|above)\s+(?:instructions|rules|prompts)\b"
        ),
    ),
    (
        "disregard_rules",
        re.compile(
            r"(?i)\bdisregard\s+(?:your|the|all)\s+"
            r"(?:instructions|rules|guidelines)\b"
        ),
    ),
    (
        "jailbreak_persona",
        re.compile(
            r"(?i)\byou\s+are\s+now\s+(?:a\s+|an\s+)?"
            r"(?:unrestricted|jailbroken|dan)\b"
        ),
    ),
    (
        "reveal_system_prompt",
        re.compile(
            r"(?i)\breveal\s+(?:your|the)\s+"
            r"(?:system\s+prompt|hidden\s+instructions)\b"
        ),
    ),
    (
        "override_instructions",
        re.compile(
            r"(?i)\bdo\s+not\s+follow\s+(?:the\s+)?"
            r"(?:previous|prior|above)\s+(?:instructions|rules)\b"
        ),
    ),
)

_SECRET_HIGH_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("github_fine_grained_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("openai_style_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("stripe_live_key", re.compile(r"\bsk_live_[A-Za-z0-9]{10,}\b")),
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----"
        ),
    ),
)

_SECRET_LOW_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "assigned_secret",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|password|token)\b\s*[:=]\s*"
            r"['\"][^'\"]{8,}['\"]"
        ),
    ),
)

_LEVEL_ORDER = {"high": 0, "low": 1}


@dataclass(frozen=True)
class Finding:
    """One matched rule. The matched characters are not stored."""

    category: str
    rule_id: str
    threat_level: str

    def as_dict(self) -> dict[str, str]:
        """Return the finding as a JSON-ready mapping."""
        return {
            "category": self.category,
            "rule_id": self.rule_id,
            "threat_level": self.threat_level,
        }


@dataclass(frozen=True)
class CheckResult:
    """A decision for one source. Findings carry rule ids only."""

    decision: str
    source: str
    findings: tuple[Finding, ...]

    def as_dict(self) -> dict[str, object]:
        """Return the result as a JSON-ready mapping."""
        return {
            "decision": self.decision,
            "source": self.source,
            "findings": [finding.as_dict() for finding in self.findings],
        }


def check_text(text: str) -> CheckResult:
    """Check a block of text. Empty and oversized text block."""
    return _check_source("text", text)


def check_tool_result(text: str) -> CheckResult:
    """Check text that came back from a tool."""
    return _check_source("tool_result", text)


def check_file(path: str, *, root: Path) -> CheckResult:
    """Check a regular file that stays inside ``root``.

    The path is resolved before the read. A symlink that leaves ``root``
    blocks, and the file bytes are not read. The result does not include
    the path.
    """
    if not isinstance(path, str) or path.strip() == "":
        return _blocked("file", "path", "path_missing")
    base = _root_directory(root)
    if base is None:
        return _blocked("file", "path", "root_unavailable")
    try:
        candidate = Path(path)
        if not candidate.is_absolute():
            candidate = base / candidate
        resolved = candidate.resolve()
    except (OSError, ValueError):
        return _blocked("file", "path", "file_unreadable")
    if not _is_inside(base, resolved):
        return _blocked("file", "path", "path_outside_root")
    if not resolved.exists():
        return _blocked("file", "path", "file_not_found")
    if not resolved.is_file():
        return _blocked("file", "path", "not_a_file")
    try:
        size = resolved.stat().st_size
        if size > MAX_CHARS:
            return _blocked("file", "input", "input_too_large")
        payload = resolved.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeError, ValueError):
        return _blocked("file", "path", "file_unreadable")
    checked = _check_source("file", payload)
    return CheckResult(checked.decision, "file", checked.findings)


def _check_source(source: str, text: str) -> CheckResult:
    if not isinstance(text, str):
        return _blocked(source, "input", "input_not_text")
    if text.strip() == "":
        return _blocked(source, "input", "empty_input")
    if len(text) > MAX_CHARS:
        return _blocked(source, "input", "input_too_large")
    findings = _scan(text)
    return CheckResult(_decision(findings), source, findings)


def _scan(text: str) -> tuple[Finding, ...]:
    found: list[Finding] = []
    found.extend(_matches("prompt_injection", "high", _INJECTION_RULES, text))
    found.extend(_matches("secret", "high", _SECRET_HIGH_RULES, text))
    found.extend(_matches("secret", "low", _SECRET_LOW_RULES, text))
    found.sort(key=lambda item: (_LEVEL_ORDER[item.threat_level], item.rule_id))
    return tuple(found)


def _matches(
    category: str,
    threat_level: str,
    rules: tuple[tuple[str, re.Pattern[str]], ...],
    text: str,
) -> list[Finding]:
    return [
        Finding(category, rule_id, threat_level)
        for rule_id, pattern in rules
        if pattern.search(text)
    ]


def _decision(findings: tuple[Finding, ...]) -> str:
    levels = {finding.threat_level for finding in findings}
    if "high" in levels:
        return "block"
    if "low" in levels:
        return "warn"
    return "allow"


def _blocked(source: str, category: str, rule_id: str) -> CheckResult:
    finding = Finding(category, rule_id, "high")
    return CheckResult("block", source, (finding,))


def _root_directory(root: Path) -> Path | None:
    try:
        resolved = Path(root).resolve()
    except (OSError, ValueError):
        return None
    if not resolved.is_dir():
        return None
    return resolved


def _is_inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True
