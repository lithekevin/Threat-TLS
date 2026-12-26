"""The samples are real output of each tool, recorded in the lab (metasploit.txt has made-up leaked data)."""
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

import attacks

SAMPLES = Path(__file__).parent / "samples"


def sample(name):
    return (SAMPLES / name).read_text()


def only_verdicts(parsed):
    return {attack: vulnerable for attack, (vulnerable, _) in parsed.items()}


class ReadingToolOutput(unittest.TestCase):
    def test_testssl(self):
        wanted = ["BEAST", "CCS Injection", "CRIME", "Heartbleed", "Logjam", "ROBOT", "Sweet32"]
        self.assertEqual(only_verdicts(attacks.parse_testssl(sample("testssl.json"), wanted)), {
            "BEAST": True, "CCS Injection": True, "CRIME": False, "Heartbleed": True, "Logjam": False, "ROBOT": False,
            "Sweet32": None,  # not in this report
        })

    def test_nmap(self):
        parsed = attacks.parse_nmap(sample("nmap.xml"), ["CCS Injection", "Heartbleed", "POODLE", "Ticketbleed"])
        self.assertEqual(only_verdicts(parsed), {
            "CCS Injection": None,  # not in this report
            "Heartbleed": True, "POODLE": True, "Ticketbleed": False,
        })

    def test_nmap_states(self):
        for state, vulnerable in (("VULNERABLE", True), ("LIKELY VULNERABLE", True), ("VULNERABLE (DoS)", True),
                                  ("NOT VULNERABLE", False), ("UNKNOWN (unable to test)", None)):
            report = (f'<?xml version="1.0"?><nmaprun><script id="ssl-poodle" output="...">'
                      f'<table><elem key="state">{state}</elem></table></script></nmaprun>')
            self.assertEqual(only_verdicts(attacks.parse_nmap(report, ["POODLE"])), {"POODLE": vulnerable}, state)

    def test_anonymous_connections_are_not_logjam(self):
        report = """<?xml version="1.0"?><nmaprun><script id="ssl-dh-params" output="...">
            <table key="NMAP-1"><elem key="title">Anonymous Diffie-Hellman Key Exchange MitM Vulnerability</elem>
                <elem key="state">VULNERABLE</elem></table>
            <table key="CVE-2015-4000"><elem key="title">DHE_EXPORT Ciphers Downgrade MitM (Logjam)</elem>
                <elem key="state">%s</elem></table></script></nmaprun>"""
        for state, vulnerable in (("NOT VULNERABLE", False), ("VULNERABLE", True)):
            self.assertEqual(only_verdicts(attacks.parse_nmap(report % state, ["Logjam"])), {"Logjam": vulnerable})

    def test_a_crashed_nmap_script_is_not_a_pass(self):
        report = '<?xml version="1.0"?><nmaprun><script id="ssl-poodle" output="ERROR: Script execution failed"/></nmaprun>'
        self.assertEqual(only_verdicts(attacks.parse_nmap(report, ["POODLE"])), {"POODLE": None})

    def test_osaft(self):
        parsed = attacks.parse_osaft(sample("osaft.txt"), ["Heartbleed", "Lucky13", "POODLE", "RC4"])
        self.assertEqual(only_verdicts(parsed), {"Heartbleed": False, "Lucky13": True, "POODLE": True, "RC4": None})

    def test_osaft_placeholder_is_not_a_verdict(self):
        # what it says about a healthy server that ignores the Heartbleed probe
        line = "Connection is safe against Heartbleed attack:\tno (<<undefined>>)"
        self.assertEqual(only_verdicts(attacks.parse_osaft(line, ["Heartbleed"])), {"Heartbleed": None})

    def test_metasploit(self):
        parsed = attacks.parse_metasploit(sample("metasploit.txt"), ["CCS Injection", "Heartbleed", "ROBOT"])
        self.assertEqual(only_verdicts(parsed), {"CCS Injection": True, "Heartbleed": True, "ROBOT": False})

    def test_stolen_memory_is_not_kept(self):
        self.assertIn("password", sample("metasploit.txt"))
        parsed = attacks.parse_metasploit(sample("metasploit.txt"), ["CCS Injection", "Heartbleed", "ROBOT"])
        self.assertNotIn("password", "".join(evidence for _, evidence in parsed.values()))

    def test_no_output_means_no_answer(self):
        self.assertEqual(only_verdicts(attacks.parse_testssl("[]", ["RC4"])), {"RC4": None})
        self.assertEqual(only_verdicts(attacks.parse_osaft("", ["RC4"])), {"RC4": None})
        self.assertEqual(only_verdicts(attacks.parse_metasploit("", ["ROBOT"])), {"ROBOT": None})


class RunningTools(unittest.TestCase):
    def test_each_tool_starts_once_for_all_its_checks(self):
        started = []

        def fake(tool):
            def run(ip, port, wanted, version):
                started.append(tool)
                return dict.fromkeys(wanted, (False, ""))
            return run

        tools = {tool: (fake(tool), checks) for tool, (_, checks) in attacks.TOOLS.items()}
        with mock.patch.object(attacks, "TOOLS", tools):
            results = list(attacks.run_checks("10.0.2.7", 443, ["Heartbleed", "CCS Injection", "POODLE"]))
        self.assertEqual(sorted(started), ["Metasploit", "Nmap", "OSAFT", "TestSSL"])
        self.assertEqual(len(results), 10)

    def test_a_tool_that_hangs_is_stopped_with_its_helpers(self):
        with mock.patch.object(attacks, "TIMEOUT", 0.3), self.assertRaises(attacks.subprocess.TimeoutExpired):
            attacks.run("sh", "-c", "sleep 30 & sleep 30")

    def test_ctrl_c_does_not_wait_for_the_tools(self):
        program = """if True:
            import attacks
            attacks.stop_tools_on_exit()
            attacks.TOOLS = {"Slow": (lambda *_: print("started", flush=True) or attacks.run("sleep", 60), {"RC4": None})}
            list(attacks.run_checks("10.0.2.7", 443, ["RC4"]))"""
        with subprocess.Popen([sys.executable, "-c", program], stdout=subprocess.PIPE) as process:
            process.stdout.readline()
            time.sleep(0.3)
            process.send_signal(signal.SIGINT)
            self.assertEqual(process.wait(timeout=5), 130)

    def test_a_missing_tool_is_skipped(self):
        def missing(*_):
            raise FileNotFoundError
        with mock.patch.dict(attacks.TOOLS, {"Nmap": (missing, attacks.NMAP)}), self.assertLogs("threat-tls"):
            self.assertEqual(attacks.run_tool("Nmap", "10.0.2.7", 443, ["POODLE"], ""), [])
