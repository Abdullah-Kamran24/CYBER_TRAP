"""
Phase 2 - SSH client fingerprinting.

A fingerprint describes the technical characteristics of the SSH client
software (version banner, HASSH and negotiated algorithms). It does NOT
identify a person, a physical device, its operating system or MAC address:
those cannot be observed from SSH metadata across a routed network, so they
are always reported as unknown.
"""

import hashlib
import json

CLIENTS = {
    "openssh": "OpenSSH",
    "putty": "PuTTY",
    "paramiko": "Paramiko",
    "dropbear": "Dropbear",
    "libssh2": "LibSSH2",
    "libssh": "LibSSH",
    "asyncssh": "AsyncSSH",
    "go": "Go x/crypto/ssh",
    "jsch": "JSch",
    "winscp": "WinSCP",
    "nmap": "Nmap",
}

MAX_FIELD = 1024


def identify_client(version):
    if not version:
        return "Unknown"
    value = version.lower()
    # Strip the protocol prefix so "SSH-2.0-Go" does not match everything.
    software = value.split("-", 2)[-1] if value.startswith("ssh-") else value
    for keyword, name in CLIENTS.items():
        if software.startswith(keyword) or keyword in software.split("_")[0]:
            return name
    return "Other or unknown"


def generate_fingerprint(version=None, hassh=None):
    if not version and not hassh:
        return None
    data = {
        "protocol": "SSH",
        "client_version": (version or "").strip(),
        "hassh": (hassh or "").strip(),
    }
    digest = hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()
    return "CT_" + digest


def join_list(value):
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        value = ",".join(str(item) for item in value)
    text = str(value).strip()
    return text[:MAX_FIELD] or None


def build_device_profile(source_ip, version=None, hassh=None, kex=None, terminal=None):
    """
    kex:      dict from a cowrie.client.kex event (kexAlgs, keyAlgs, encCS, macCS, compCS)
    terminal: dict from cowrie.client.size (width, height)
    """
    kex = kex or {}
    terminal = terminal or {}

    available = [name for name, present in (
        ("version", version), ("HASSH", hassh), ("algorithms", kex),
    ) if present]

    return {
        "source_ip": source_ip,
        "protocol": "SSH",
        "client_family": identify_client(version),
        "client_version": version,
        "hassh": hassh,
        "fingerprint_id": generate_fingerprint(version, hassh),
        "operating_system": "Unknown",
        "physical_device": "Unknown",
        "mac_address": None,
        "fingerprint_basis": (
            "Version and HASSH" if version and hassh
            else "Partial metadata" if version or hassh
            else "Unavailable"
        ),
        "kex_algorithms": join_list(kex.get("kexAlgs")),
        "host_key_algorithms": join_list(kex.get("keyAlgs")),
        "encryption_algorithms": join_list(kex.get("encCS")),
        "mac_algorithms": join_list(kex.get("macCS")),
        "compression_algorithms": join_list(kex.get("compCS")),
        "terminal_size": (
            f"{terminal.get('width')}x{terminal.get('height')}"
            if terminal.get("width") and terminal.get("height") else None
        ),
        "characteristics": ", ".join(available) if available else "None observed",
    }


if __name__ == "__main__":
    print(json.dumps(build_device_profile("172.20.0.3", version="SSH-2.0-OpenSSH_9.6"), indent=4))
