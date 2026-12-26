"""Checks that every tool reaches the right verdicts about the lab's two servers.

Run by ../verify.sh, which first opens the weak connections. Exits with an error if a verdict is wrong or missing.
"""
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime

from attacks import TOOLS

EXPECTED = {
    "10.0.2.7:443": {  # server-nginx
        True: ["BEAST", "CCS Injection", "Certificate", "DROWN", "Heartbleed", "Lucky13", "POODLE", "RC4", "Sweet32"],
        False: ["ROBOT", "Ticketbleed"],
    },
    "10.0.2.5:443": {  # server-apache
        True: ["BEAST", "CRIME", "Certificate", "Lucky13", "POODLE", "RC4", "Sweet32"],
        False: ["CCS Injection", "Heartbleed", "Logjam", "ROBOT", "Ticketbleed"],
    },
}
WORDS = {True: "vulnerable", False: "not vulnerable", None: "no clear answer", "none": "no verdict at all"}
QUIET, LIMIT = 60, 600  # give up after this many seconds without news, or in total


def verdicts(server, since):
    """(server, attack, tool) -> verdict, leaving out what was found before this check began."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:5000/api/server_details/{server}") as reply:
            return {(server, result["attack_name"], result["tool"]): result["vulnerable"]
                    for result in json.load(reply)["attacks"]
                    if datetime.fromisoformat(result["timestamp"]).timestamp() >= since}
    except urllib.error.HTTPError:  # nothing found yet
        return {}


def main(since=0):
    expected = {(server, attack, tool): verdict
                for server, answers in EXPECTED.items() for verdict, attacks in answers.items() for attack in attacks
                for tool, (_, checks) in TOOLS.items() if attack in checks}
    started = last_news = time.time()
    found = {}
    while time.time() - last_news < QUIET and time.time() - started < LIMIT:
        now = {key: verdict for server in EXPECTED for key, verdict in verdicts(server, float(since)).items()}
        if now != found:
            found, last_news = now, time.time()
        if expected.keys() <= found.keys() and time.time() - last_news > 10:
            break
        time.sleep(1)

    marks = []
    for key in sorted(expected.keys() | found.keys()):
        server, attack, tool = key
        verdict, right = found.get(key, "none"), expected.get(key, "none")
        if verdict == right:
            marks.append("ok")
        elif verdict is None and any(found.get((server, attack, other)) == right for other in TOOLS):
            marks.append("unclear")  # one tool could not tell, but another one could
        else:
            marks.append("WRONG")
        print(f"{marks[-1]:<8} {server:<13} {attack:<13} {tool:<11} {WORDS[verdict]}"
              + ("" if verdict == right else f"   (should be: {WORDS[right]})"))
    print(f"\n{marks.count('ok')} of {len(expected)} verdicts are right, "
          f"{marks.count('unclear')} unclear, {marks.count('WRONG')} wrong")
    return "WRONG" in marks


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
