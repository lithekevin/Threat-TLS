"""Reads the TLS handshakes logged by an IDS and works out which attacks each server may be open to.

Suricata and Zeek both log every handshake as one line of JSON. The server's answer (protocol version,
cipher suite, extensions, compression) is enough to tell which attacks are worth testing; attacks.py
then finds out whether they really work.
"""
import json
from dataclasses import dataclass
from pathlib import Path

VERSIONS = {0x0002: "SSLv2", 0x0300: "SSLv3", 0x0301: "TLSv10", 0x0302: "TLSv11", 0x0303: "TLSv12", 0x0304: "TLSv13"}
HEARTBEAT, SESSION_TICKET, SUPPORTED_VERSIONS = 15, 35, 43  # TLS extension numbers

# IANA's registry of cipher suites: number -> name
CIPHER_SUITES = {
    int(number, 16): name
    for number, name in json.loads(Path(__file__).with_name("cipher_suites.json").read_text()).items()
}

SMALL_BLOCK_CIPHERS = ("_3DES_", "_DES_", "_DES40_", "_RC2_", "_IDEA_")
# Weaknesses of the version or cipher suite itself, which the allow-list can switch off.
PROTOCOL_ATTACKS = {"BEAST", "DROWN", "FREAK", "Logjam", "Lucky13", "POODLE", "RC4", "ROBOT", "Sweet32"}


@dataclass(frozen=True)
class Handshake:
    client: str
    ip: str
    port: int
    version: str = ""
    cipher: str = ""
    extensions: frozenset = frozenset()
    compression: bool = False

    def suspected_attacks(self, allowed_versions=(), allowed_ciphers=()):
        """The attacks this answer hints at.

        Weak versions and ciphers are visible directly. Bugs such as Heartbleed are not, so they are
        suspected wherever the feature they live in is switched on.
        """
        if self.version == "SSLv2":
            suspects = {"DROWN"}
        elif self.version == "TLSv13":
            suspects = {"Certificate"}
        else:
            suspects = {"Certificate", "CCS Injection"}
        if "_CBC_" in self.cipher:
            suspects.add("Lucky13")
            if self.version in ("SSLv3", "TLSv10"):
                suspects.add("BEAST")
            if self.version == "SSLv3":
                suspects.add("POODLE")
        if any(name in self.cipher for name in SMALL_BLOCK_CIPHERS):
            suspects.add("Sweet32")
        if "_RC4_" in self.cipher:
            suspects.add("RC4")
        if self.cipher.startswith("TLS_RSA_"):
            suspects.add("ROBOT")
            if "_EXPORT" in self.cipher:
                suspects.add("FREAK")
        if self.cipher.startswith(("TLS_DH_", "TLS_DHE_")):
            suspects.add("Logjam")
        if HEARTBEAT in self.extensions:
            suspects.add("Heartbleed")
        if SESSION_TICKET in self.extensions:
            suspects.add("Ticketbleed")
        if self.compression:
            suspects.add("CRIME")
        if self.version in allowed_versions or self.cipher in allowed_ciphers:
            suspects -= PROTOCOL_ATTACKS
        return suspects


def from_suricata(line):
    """A line of eve.json, as configured in ids/suricata.yaml. Returns None if it holds no server answer."""
    event = json.loads(line)
    if event.get("event_type") == "alert":
        # ids/suricata.rules covers the two things Suricata's TLS log leaves out.
        found = {1: {"version": "SSLv2"}, 2: {"compression": True}}.get(event["alert"]["signature_id"])
        return found and Handshake(event["dest_ip"], event["src_ip"], event["src_port"], **found)
    fingerprint = event.get("tls", {}).get("ja3s", {}).get("string")
    if not fingerprint:
        return None
    version, cipher, extensions = fingerprint.split(",")  # e.g. "771,49169,65281-11-35-15"
    extensions = frozenset(int(number) for number in extensions.split("-") if number)
    return Handshake(
        event["src_ip"], event["dest_ip"], event["dest_port"],
        # TLS 1.3 calls itself 1.2 and tells the truth in an extension.
        "TLSv13" if SUPPORTED_VERSIONS in extensions else VERSIONS.get(int(version), ""),
        CIPHER_SUITES.get(int(cipher), ""),
        extensions,
    )


def from_zeek(line):
    """A line of ssl.log, as configured in ids/zeek.zeek. Returns None if it holds no server answer."""
    entry = json.loads(line)
    if not entry.get("version", "").startswith(("SSL", "TLS")):  # unfinished, or DTLS, which runs over UDP
        return None
    return Handshake(
        entry["id.orig_h"], entry["id.resp_h"], entry["id.resp_p"],
        entry["version"],
        entry.get("cipher", ""),
        frozenset(entry.get("ssl_server_exts", ())),
        entry.get("comp_method", 0) != 0,
    )
