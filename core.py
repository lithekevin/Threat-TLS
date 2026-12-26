"""Threat-TLS: follows the log of an IDS and tests the servers whose TLS handshakes look weak.

  python app.py                                     watch Suricata, with a web page on port 5000
  python core.py                                    the same without the web page
  python core.py --ids Zeek                         watch Zeek instead
  python core.py --host 10.0.2.7:443                test one server for everything, now
  python core.py --host 10.0.2.7:443 --attack rc4   test it for one attack
"""
import argparse
import ipaddress
import json
import logging
import os
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import handshake
from attacks import ATTACKS, run_checks, stop_tools_on_exit
from db import save_result

log = logging.getLogger("threat-tls")

IDS = {
    "Suricata": ("/var/log/suricata/eve-tls.json", handshake.from_suricata),
    "Zeek": ("/usr/local/zeek/logs/current/ssl.log", handshake.from_zeek),
}
PRIVATE_NETWORKS = [ipaddress.IPv4Network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


class Monitor:
    """Decides what to test: every suspected attack once per server, however many connections show it.

    Only servers in `networks` are tested. The IDS also sees people visit other people's websites, and
    those are not ours to attack.
    """

    def __init__(self, networks=PRIVATE_NETWORKS, allowed_versions=(), allowed_ciphers=(),
                 retest_after=24 * 3600, collect_for=5, servers_at_once=2):
        self.networks = networks
        self.allowed = allowed_versions, allowed_ciphers
        self.retest_after = retest_after
        self.collect_for = collect_for
        self.last_tested = {}  # (server, attack) -> when
        self.waiting = {}  # server -> {attack: TLS version it was seen with}
        self.lock = threading.Lock()
        self.workers = ThreadPoolExecutor(servers_at_once)

    def observe(self, seen):
        """Takes one handshake and queues the attacks it hints at, unless they were tested recently."""
        if not any(ipaddress.ip_address(seen.ip) in network for network in self.networks):
            return
        if seen.client == own_address_towards(seen.ip):
            return  # our own tests look very suspicious indeed
        server, now = (seen.ip, seen.port), time.monotonic()
        with self.lock:
            due = [attack for attack in seen.suspected_attacks(*self.allowed)
                   if now - self.last_tested.get((server, attack), -self.retest_after) >= self.retest_after]
            if not due:
                return
            is_queued = server in self.waiting
            for attack in due:
                self.last_tested[server, attack] = now
                self.waiting.setdefault(server, {})[attack] = seen.version
        if not is_queued:
            self.workers.submit(self.test, server)

    def test(self, server):
        time.sleep(self.collect_for)  # connections come in bursts: gather them, so one run covers them all
        with self.lock:
            suspects = self.waiting.pop(server)
        try:
            for result in run_checks(*server, suspects, version=suspects.get("Heartbleed", "")):
                log_result(*server, result)
                save_result(*server, result)
        except Exception:
            log.exception("Testing %s:%s failed", *server)


def own_address_towards(ip):
    """The address this machine uses to talk to `ip`. No packet is sent."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect((ip, 9))
            return probe.getsockname()[0]
        except OSError:
            return None


def follow(path):
    """Yields every line added to a log from now on. Waits for the file, and survives log rotation."""
    skip_old_lines = os.path.exists(path)
    if not skip_old_lines:
        log.info("Waiting for %s", path)
    while True:
        try:
            file = open(path, "rb")
        except FileNotFoundError:
            time.sleep(1)
            continue
        with file:
            if skip_old_lines:
                file.seek(0, os.SEEK_END)
                skip_old_lines = False
            line = b""
            while True:
                line += file.readline()
                if line.endswith(b"\n"):
                    yield line
                    line = b""
                elif was_rotated(file, path):
                    break
                else:
                    time.sleep(0.5)


def was_rotated(file, path):
    try:
        current = os.stat(path)
    except FileNotFoundError:
        return False  # the new file has not appeared yet
    return current.st_ino != os.fstat(file.fileno()).st_ino or current.st_size < file.tell()


def watch(ids="Suricata", log_path=None, config=None, networks=PRIVATE_NETWORKS):
    default_path, read = IDS[ids]
    settings = {}
    if config:
        with open(config) as file:
            settings = json.load(file)
    monitor = Monitor(networks, set(settings.get("versions", ())), set(settings.get("ciphers", ())))
    log.info("Watching %s for servers in %s", ids, ", ".join(map(str, networks)))
    for line in follow(log_path or default_path):
        try:
            seen = read(line)
        except (KeyError, ValueError) as error:
            log.warning("Skipping a line %s should not have written: %r", ids, error)
            continue
        if seen:
            monitor.observe(seen)


def test_host(host, attack=None):
    """Tests one server right away. Returns True if it is vulnerable to anything."""
    ip, _, port = host.partition(":")
    port = int(port or 443)
    vulnerable = False
    for result in run_checks(ip, port, [attack] if attack else ATTACKS):
        log_result(ip, port, result)
        vulnerable |= bool(result.vulnerable)
    return vulnerable


def log_result(ip, port, result):
    verdict = {True: "VULNERABLE", False: "not vulnerable", None: "no clear answer"}[result.vulnerable]
    log.info("%s:%s  %-14s %-11s %s", ip, port, result.attack, result.tool, verdict)


def attack_name(text):
    """Accepts any spelling: heartbleed, ccs_injection, "CCS Injection"."""
    def plain(name):
        return name.lower().replace("_", "").replace("-", "").replace(" ", "")
    for name in ATTACKS:
        if plain(name) == plain(text):
            return name
    raise argparse.ArgumentTypeError(f"unknown attack {text!r}; choose from {', '.join(ATTACKS)}")


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ids", "--IDS", choices=IDS, default="Suricata", help="which IDS to follow")
    parser.add_argument("--log", metavar="FILE", help="where that IDS writes its TLS log")
    parser.add_argument("--json", metavar="FILE", help="JSON file with TLS versions and ciphers to allow")
    parser.add_argument("--networks", metavar="CIDR", nargs="+", type=ipaddress.IPv4Network, default=PRIVATE_NETWORKS,
                        help="only test servers in these networks (default: private addresses)")
    return parser


def main():
    parser = argument_parser()
    parser.add_argument("--host", metavar="IP:PORT", help="test this server now instead of watching an IDS")
    parser.add_argument("--attack", type=attack_name, help="with --host: test only this attack")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    stop_tools_on_exit()
    if args.host:
        sys.exit(test_host(args.host, args.attack))
    watch(args.ids, args.log, args.json, args.networks)


if __name__ == "__main__":
    main()
