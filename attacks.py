"""Finds out whether suspected attacks really work, using testssl, nmap, o-saft and Metasploit.

Each tool is started once per server and does all its checks in that run: starting the tools is what
costs time. Every verdict is True (vulnerable), False (not vulnerable) or None (the tool gave no clear
answer, for example because it timed out). None is never reported as secure.
"""
import contextlib
import json
import logging
import os
import re
import signal
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ElementTree
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from certificate import certificate_problems

log = logging.getLogger("threat-tls")
TIMEOUT = 600  # seconds for one tool run
ANSI_CODES = re.compile(r"\x1b\[[0-9;]*m")
running = set()  # the tools running right now


@dataclass
class Result:
    attack: str
    tool: str
    vulnerable: bool | None
    log: str
    seconds: float


def run(*command):
    """Runs a tool and returns what it printed. A tool that hangs is stopped together with its helpers."""
    process = subprocess.Popen(
        [str(part) for part in command], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=True,
    )
    running.add(process)
    try:
        return ANSI_CODES.sub("", process.communicate(timeout=TIMEOUT)[0])
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        raise
    finally:
        running.discard(process)


def stop_tools_on_exit():
    """Makes Ctrl-C and `kill` stop the running tools too, instead of waiting minutes for them to finish."""
    def quit_now(*_):
        for process in list(running):
            with contextlib.suppress(ProcessLookupError):  # it finished just now
                os.killpg(process.pid, signal.SIGKILL)
        os._exit(130)  # the usual exit code after Ctrl-C

    signal.signal(signal.SIGINT, quit_now)
    signal.signal(signal.SIGTERM, quit_now)


# --- testssl: attack -> (option, id in the JSON report)

TESTSSL = {
    "BEAST": ("--beast", "BEAST"),
    "CCS Injection": ("--ccs-injection", "CCS"),
    "CRIME": ("--crime", "CRIME_TLS"),
    "DROWN": ("--drown", "DROWN"),
    "FREAK": ("--freak", "FREAK"),
    "Heartbleed": ("--heartbleed", "heartbleed"),
    "Logjam": ("--logjam", "LOGJAM"),
    "Lucky13": ("--lucky13", "LUCKY13"),
    "POODLE": ("--poodle", "POODLE_SSL"),
    "RC4": ("--rc4", "RC4"),
    "ROBOT": ("--robot", "ROBOT"),
    "Sweet32": ("--sweet32", "SWEET32"),
    "Ticketbleed": ("--ticketbleed", "ticketbleed"),
}


def run_testssl(ip, port, attacks, version):
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder, "report.json")
        output = run("testssl", "--quiet", "--color", "0", "--warnings", "off", "--jsonfile", report,
                     *(TESTSSL[attack][0] for attack in attacks), f"{ip}:{port}")
        return parse_testssl(report.read_text() if report.exists() else "[]", attacks, output)


def parse_testssl(report, attacks, output=""):
    findings = json.loads(report)
    verdicts = {}
    for attack in attacks:
        own_id = re.compile(re.escape(TESTSSL[attack][1]) + r"($|[-_])")
        found = [finding for finding in findings if own_id.match(finding["id"])]
        severities = {finding["severity"] for finding in found}
        if severities & {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            vulnerable = True
        else:
            vulnerable = False if "OK" in severities else None
        evidence = "\n".join(f"{finding['id']}: {finding['finding']} ({finding['severity']})" for finding in found)
        verdicts[attack] = vulnerable, evidence or output[-2000:] or "no answer"
    return verdicts


# --- nmap: attack -> script. Its sslv2-drown is left out: nmap 7.93 crashes on the servers it should find.

NMAP = {
    "CCS Injection": "ssl-ccs-injection",
    "Heartbleed": "ssl-heartbleed",
    "Logjam": "ssl-dh-params",
    "POODLE": "ssl-poodle",
    "Ticketbleed": "tls-ticketbleed",
}


def run_nmap(ip, port, attacks, version):
    # vulns.showall: also report what is NOT vulnerable, so that silence is not mistaken for a pass
    return parse_nmap(run("nmap", "-Pn", "-T4", "-p", port, "--script", ",".join(NMAP[attack] for attack in attacks),
                          "--script-args", "vulns.showall", "-oX", "-", ip), attacks)


def parse_nmap(report, attacks):
    start = report.find("<?xml")
    scripts = {script.get("id"): script for script in ElementTree.fromstring(report[start:]).iter("script")}
    verdicts = {}
    for attack in attacks:
        script = scripts.get(NMAP[attack])
        states = [] if script is None else [
            table.findtext("elem[@key='state']") for table in script.iter("table")
            if table.find("elem[@key='state']") is not None
            # ssl-dh-params reports this one too: just as bad, but not Logjam
            and not table.findtext("elem[@key='title']", "").startswith("Anonymous Diffie-Hellman")
        ]
        if any("VULNERABLE" in state and "NOT" not in state for state in states):
            vulnerable = True
        else:
            vulnerable = False if states and all(state == "NOT VULNERABLE" for state in states) else None
        verdicts[attack] = vulnerable, "no answer" if script is None else script.get("output").strip()
    return verdicts


# --- o-saft: attack -> command. Three of its checks are left out because they gave wrong answers in the lab:
#   +crime calls every server safe, as today's OpenSSL no longer offers compression
#   +freak calls servers with export ciphers safe, unless they speak SSLv3
#   +logjam mistakes X25519, which nearly every modern server uses, for a weak Diffie-Hellman key

OSAFT = {
    "BEAST": "+beast",
    "DROWN": "+drown",
    "Heartbleed": "+heartbleed",
    "Lucky13": "+lucky13",
    "POODLE": "+poodle",
    "RC4": "+rc4",
    "Sweet32": "+sweet32",
}


def run_osaft(ip, port, attacks, version):
    return parse_osaft(run("o-saft", "--no-dns", *(OSAFT[attack] for attack in attacks), f"{ip}:{port}"), attacks)


def parse_osaft(output, attacks):
    verdicts = {}
    for attack in attacks:
        name = "Lucky 13" if attack == "Lucky13" else attack
        answer = re.search(rf"^Connection is safe against {name}\b[^\n]*:\s*(yes|no)\b[^\n]*", output, re.I | re.M)
        if not answer:
            verdicts[attack] = None, output[-2000:] or "no answer"
        else:  # "no (<<undefined>>)" means that the check did not work, not that the server is unsafe
            verdicts[attack] = None if "<<" in answer[0] else answer[1] == "no", answer[0]
    return verdicts


# --- Metasploit: attack -> (module, text when vulnerable, text when not)

METASPLOIT = {
    "CCS Injection": ("openssl_ccs", "probably vulnerable", "probably not vulnerable"),
    "Heartbleed": ("openssl_heartbleed", "Heartbeat response with leak", "No Heartbeat response"),
    "ROBOT": ("bleichenbacher_oracle", "- Vulnerable:", "no working oracle found"),
}
TLS_VERSION = {"SSLv3": "SSLv3", "TLSv10": "1.0", "TLSv11": "1.1", "TLSv12": "1.2"}


def run_metasploit(ip, port, attacks, version):
    commands = [f"setg RHOSTS {ip}", f"setg RPORT {port}", "setg VERBOSE true"]
    for attack in attacks:
        commands.append(f"use auxiliary/scanner/ssl/{METASPLOIT[attack][0]}")
        if attack == "Heartbleed" and version in TLS_VERSION:
            commands.append(f"set TLS_VERSION {TLS_VERSION[version]}")
        commands.append("run")
    return parse_metasploit(run("msfconsole", "-q", "-x", "; ".join([*commands, "exit"])), attacks)


def parse_metasploit(output, attacks):
    # Every module ends with the same line, so the pieces between them belong to the attacks in order.
    pieces = output.split("Auxiliary module execution completed")
    verdicts = {}
    for attack, piece in zip(attacks, pieces + [""] * len(attacks)):
        _, bad, good = METASPLOIT[attack]
        verdicts[attack] = None, piece.strip()[-2000:] or "no answer"
        for line in piece.splitlines():
            # Keep this one line only: a successful Heartbleed test goes on to print what it stole from the server.
            if bad in line or good in line:
                verdicts[attack] = bad in line, line.strip()
                break
    return verdicts


# --- the server's certificate, checked without an external tool

def run_certificate_check(ip, port, attacks, version):
    problems = certificate_problems(ip, port)
    return {"Certificate": (bool(problems), "\n".join(problems) or "no problems found")}


TOOLS = {
    "TestSSL": (run_testssl, TESTSSL),
    "Nmap": (run_nmap, NMAP),
    "OSAFT": (run_osaft, OSAFT),
    "Metasploit": (run_metasploit, METASPLOIT),
    "Threat-TLS": (run_certificate_check, {"Certificate": None}),
}
ATTACKS = sorted({attack for _, checks in TOOLS.values() for attack in checks})


def run_checks(ip, port, attacks, version=""):
    """Tests one server for the given attacks, all tools at once. Yields Results as each tool finishes."""
    with ThreadPoolExecutor(len(TOOLS)) as pool:
        jobs = [
            pool.submit(run_tool, tool, ip, port, wanted, version)
            for tool, (_, checks) in TOOLS.items() if (wanted := sorted(set(attacks) & checks.keys()))
        ]
        for job in as_completed(jobs):
            yield from job.result()


def run_tool(tool, ip, port, attacks, version):
    started = time.monotonic()
    log.info("%s: testing %s:%s for %s", tool, ip, port, ", ".join(attacks))
    try:
        verdicts = TOOLS[tool][0](ip, port, attacks, version)
    except FileNotFoundError:
        log.warning("%s is not installed, skipping it", tool)
        return []
    except subprocess.TimeoutExpired:
        verdicts = dict.fromkeys(attacks, (None, f"no answer within {TIMEOUT} seconds"))
    except Exception as error:  # one broken tool must not stop the others
        log.exception("%s failed on %s:%s", tool, ip, port)
        verdicts = dict.fromkeys(attacks, (None, f"{type(error).__name__}: {error}"))
    seconds = time.monotonic() - started
    return [Result(attack, tool, *verdicts[attack], seconds) for attack in attacks]
