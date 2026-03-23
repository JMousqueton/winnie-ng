"""Classify events into severity + IOC tags.

Pure function — no I/O after module load.
"""
from __future__ import annotations

import re
from pathlib import Path

_DATA = Path(__file__).parent / "data"

# Load weak credential set at import time
_WEAK_CREDS: frozenset[tuple[str, str]] = frozenset()
_cred_file = _DATA / "credentials.txt"
if _cred_file.exists():
    pairs = []
    for line in _cred_file.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and ":" in line:
            u, _, p = line.partition(":")
            pairs.append((u.strip(), p.strip()))
    _WEAK_CREDS = frozenset(pairs)

# Load exploit patterns at import time
_EXPLOIT_PATTERNS: list[re.Pattern] = []
_pat_file = _DATA / "exploit_patterns.txt"
if _pat_file.exists():
    for line in _pat_file.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            try:
                _EXPLOIT_PATTERNS.append(re.compile(line, re.IGNORECASE))
            except re.error:
                pass


def classify_connection() -> tuple[str, list[str]]:
    return "LOW", ["telnet", "connection"]


def classify_auth(username: str, password: str) -> tuple[str, list[str]]:
    tags = ["telnet", "auth", "brute-force"]
    if (username, password) in _WEAK_CREDS:
        tags.append("default-creds")
        return "HIGH", tags
    return "MEDIUM", tags


def classify_command(command: str) -> tuple[str, list[str]]:
    """Return (severity, tags) for a shell command."""
    command = command.strip()
    for pattern in _EXPLOIT_PATTERNS:
        if pattern.search(command):
            tags = ["telnet", "shell", "exploit"]
            # Tag specific families
            if re.search(r"MIRAI|busybox", command, re.IGNORECASE):
                tags.append("mirai")
            if re.search(r"wget|curl|tftp", command, re.IGNORECASE):
                tags.append("download")
            if re.search(r"chmod|chown|\+x|777", command):
                tags.append("chmod")
            if re.search(r"base64|echo.*\|.*sh", command):
                tags.append("obfuscation")
            return "CRITICAL", tags
    return "MEDIUM", ["telnet", "shell", "command"]


def is_weak_cred(username: str, password: str) -> bool:
    return (username, password) in _WEAK_CREDS
