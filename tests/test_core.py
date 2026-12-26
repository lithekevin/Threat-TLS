import os
import tempfile
import threading
import time
import unittest
from unittest import mock

import core
from handshake import Handshake

SSLV3 = Handshake("10.0.2.6", "10.0.2.7", 443, "SSLv3", "TLS_RSA_WITH_3DES_EDE_CBC_SHA")
RC4 = Handshake("10.0.2.6", "10.0.2.7", 443, "TLSv12", "TLS_ECDHE_RSA_WITH_RC4_128_SHA")


class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.runs = []
        for name, stand_in in (("run_checks", self.fake_run), ("own_address_towards", lambda ip: "10.0.2.8")):
            patch = mock.patch.object(core, name, stand_in)
            patch.start()
            self.addCleanup(patch.stop)

    def fake_run(self, ip, port, attacks, version):
        self.runs.append((ip, port, set(attacks)))
        return []

    def finish(self, monitor):
        monitor.workers.shutdown(wait=True)
        return self.runs

    def test_a_burst_of_connections_becomes_one_run(self):
        monitor = core.Monitor(collect_for=0.2)
        for _ in range(50):
            monitor.observe(SSLV3)
            monitor.observe(RC4)
        self.assertEqual(self.finish(monitor), [("10.0.2.7", 443, SSLV3.suspected_attacks() | RC4.suspected_attacks())])

    def test_only_new_suspicions_are_tested_later(self):
        monitor = core.Monitor(collect_for=0)
        monitor.observe(SSLV3)
        time.sleep(0.2)
        monitor.observe(SSLV3)
        monitor.observe(RC4)
        self.assertEqual([attacks for _, _, attacks in self.finish(monitor)], [SSLV3.suspected_attacks(), {"RC4"}])

    def test_servers_are_tested_again_after_a_while(self):
        monitor = core.Monitor(collect_for=0, retest_after=0.1)
        monitor.observe(RC4)
        time.sleep(0.3)
        monitor.observe(RC4)
        self.assertEqual(len(self.finish(monitor)), 2)

    def test_only_servers_in_our_networks_are_tested(self):
        website = Handshake("10.0.2.6", "93.184.216.34", 443, "TLSv12", "TLS_ECDHE_RSA_WITH_RC4_128_SHA")
        ipv6 = Handshake("fd00::6", "fd00::7", 443, "TLSv12", "TLS_ECDHE_RSA_WITH_RC4_128_SHA")
        monitor = core.Monitor(collect_for=0)
        monitor.observe(website)
        monitor.observe(ipv6)
        self.assertEqual(self.finish(monitor), [])
        monitor = core.Monitor([core.ipaddress.IPv4Network("93.184.216.0/24")], collect_for=0)
        monitor.observe(website)
        monitor.observe(RC4)
        self.assertEqual([ip for ip, _, _ in self.finish(monitor)], ["93.184.216.34"])

    def test_its_own_connections_are_ignored(self):
        monitor = core.Monitor(collect_for=0)
        monitor.observe(Handshake("10.0.2.8", "10.0.2.7", 443, "SSLv3", "TLS_RSA_WITH_RC4_128_MD5"))
        self.assertEqual(self.finish(monitor), [])


class FollowTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = os.path.join(folder.name, "eve.json")
        self.lines = []

    def start(self, expected):
        def read():
            for line in core.follow(self.path):
                self.lines.append(line)
                if len(self.lines) == expected:
                    return
        thread = threading.Thread(target=read, daemon=True)
        thread.start()
        time.sleep(0.2)
        return thread

    def write(self, text, mode="a"):
        with open(self.path, mode) as file:
            file.write(text)
        time.sleep(0.7)

    def test_only_new_and_complete_lines(self):
        self.write("old\n")
        thread = self.start(expected=2)
        self.write("first\nsec")
        self.write("ond\n")
        thread.join(3)
        self.assertEqual(self.lines, [b"first\n", b"second\n"])

    def test_waits_for_the_file_and_survives_rotation(self):
        thread = self.start(expected=3)
        self.write("first\n")
        time.sleep(1)
        os.rename(self.path, self.path + ".1")
        self.write("second\n")
        time.sleep(1)
        self.write("3\n", mode="w")  # truncated in place, as Suricata does with append: no
        thread.join(3)
        self.assertEqual(self.lines, [b"first\n", b"second\n", b"3\n"])


class CommandLineTest(unittest.TestCase):
    def test_attack_names_can_be_spelled_freely(self):
        self.assertEqual(core.attack_name("ccs_injection"), "CCS Injection")
        self.assertEqual(core.attack_name("HEARTBLEED"), "Heartbleed")
        with self.assertRaises(core.argparse.ArgumentTypeError):
            core.attack_name("nonsense")
