"""
Decoy and honeytoken definitions (single source for the backend).

The HTTP honeypot serves the HTTP decoys (honeypot/http_decoy/decoy_files/)
and Cowrie serves the SSH decoys from its fake filesystem
(honeypot/cowrie/honeyfs/root/, installed by scripts/cowrie_configure.sh).
All content is fabricated demonstration data. The honeytoken is a synthetic
API key; only its ID is ever stored, never the value.
"""

import re
import shlex

DECOYS = [
    {"decoy_id": "DEC-HTTP-001", "protocol": "HTTP", "filename": "database_backup.sql",
     "location": "/portal/documents/database_backup.sql", "description": "Fake operations database dump (contains HT-001)"},
    {"decoy_id": "DEC-HTTP-002", "protocol": "HTTP", "filename": "customer_records.csv",
     "location": "/portal/documents/customer_records.csv", "description": "Fake customer export (fabricated names)"},
    {"decoy_id": "DEC-HTTP-003", "protocol": "HTTP", "filename": "confidential_report.pdf",
     "location": "/portal/documents/confidential_report.pdf", "description": "Fake confidential board report"},
    {"decoy_id": "DEC-SSH-001", "protocol": "SSH", "filename": "admin_passwords.txt",
     "location": "/root/admin_passwords.txt", "description": "Fake admin password list in Cowrie"},
    {"decoy_id": "DEC-SSH-002", "protocol": "SSH", "filename": "database_backup.sql",
     "location": "/root/database_backup.sql", "description": "Fake database dump in Cowrie"},
    {"decoy_id": "DEC-SSH-003", "protocol": "SSH", "filename": "config.txt",
     "location": "/root/config.txt", "description": "Fake integration config in Cowrie (contains HT-001)"},
]

HONEYTOKENS = [
    {"token_id": "HT-001", "token_type": "API credential", "status": "Active",
     "planted_in": ["DEC-HTTP-001 database_backup.sql (api_credentials table)", "DEC-SSH-003 /root/config.txt"],
     "monitored_endpoint": "HTTP honeypot /api/v1/integrations/status",
     "trigger": "Only when the key is presented to the monitored endpoint (viewing or downloading the file does not trigger it)."},
]

# Earlier decoy events (before the document portal) are still understood.
LEGACY_HTTP_DECOYS = {
    "employee_records.txt": "LEGACY-HTTP-1", "financial_report.txt": "LEGACY-HTTP-2",
    "server_config.txt": "LEGACY-HTTP-3", "admin_panel_backup.txt": "LEGACY-HTTP-4",
}
LEGACY_TOKENS = {"DEMO_TOKEN_001": "LEGACY-TOKEN"}

SSH_DECOYS = {d["filename"]: d for d in DECOYS if d["protocol"] == "SSH"}
HTTP_DECOYS = {d["filename"]: d for d in DECOYS if d["protocol"] == "HTTP"}

# Commands that only list or navigate do not count as accessing a file.
NON_ACCESS_COMMANDS = {"ls", "ll", "dir", "cd", "pwd", "echo", "which", "type", "history"}
_SPLIT = re.compile(r"\s*(?:\|\||&&|;|\|)\s*")


def ssh_decoys_in_command(command):
    """SSH decoys referenced by one shell input line, as a list of catalog entries."""
    if not command:
        return []
    found = []
    for part in _SPLIT.split(str(command)):
        try:
            words = shlex.split(part, posix=True)
        except ValueError:
            words = part.split()
        if not words:
            continue
        program = words[0].rsplit("/", 1)[-1]
        if program in ("sudo", "busybox") and len(words) > 1:
            program = words[1].rsplit("/", 1)[-1]
        if program in NON_ACCESS_COMMANDS:
            continue
        for word in words[1:]:
            name = word.rstrip("/").rsplit("/", 1)[-1].strip("'\"")
            if name in SSH_DECOYS and SSH_DECOYS[name] not in found:
                found.append(SSH_DECOYS[name])
    return found


def http_decoy_id(filename):
    if filename in HTTP_DECOYS:
        return HTTP_DECOYS[filename]["decoy_id"]
    return LEGACY_HTTP_DECOYS.get(filename)


# ------------------------------------------------------------- secret redaction
# Planted secret VALUES (fake, but still never shown in full on the dashboard,
# in notifications, reports or terminal output). Cowrie records commands as
# typed, so an attacker's `curl -H "X-API-Key: ..."` would otherwise show it.
import os as _os

_TOKEN_VALUES = {
    "HT-001": _os.environ.get("HONEYTOKEN_HT001", "CYBERTRAP-FAKE-KEY-001"),
    "LEGACY-TOKEN": "DEMO_TOKEN_001",
}
_TOKEN_PATTERN = re.compile(r"CYBERTRAP-FAKE-KEY-[A-Za-z0-9_-]+")


def redact_secrets(text):
    """Replace planted token values with '[HT-001 redacted]'. Non-strings are returned unchanged."""
    if not isinstance(text, str) or not text:
        return text
    for token_id, value in _TOKEN_VALUES.items():
        if value and value in text:
            text = text.replace(value, f"[{token_id} redacted]")
    return _TOKEN_PATTERN.sub("[token redacted]", text)


def deep_redact(value):
    """redact_secrets() applied to every string inside dicts/lists (API responses)."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [deep_redact(v) for v in value]
    if isinstance(value, dict):
        return {k: deep_redact(v) for k, v in value.items()}
    return value
