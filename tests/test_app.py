import unittest
from datetime import datetime, timezone

import db
from app import app
from attacks import Result


class WebPageTest(unittest.TestCase):
    def setUp(self):
        db.Base.metadata.drop_all(db.engine)
        db.Base.metadata.create_all(db.engine)
        self.web = app.test_client()

    def save(self, vulnerable, attack="RC4", tool="TestSSL"):
        db.save_result("10.0.2.7", 443, Result(attack, tool, vulnerable, "evidence", 1.5))

    def status(self):
        return self.web.get("/api/server_statuses").json["10.0.2.7:443"]

    def test_status_follows_the_newest_verdict(self):
        self.save(True)
        self.assertEqual(self.status(), "Vulnerable")
        self.save(False)
        self.assertEqual(self.status(), "Secure")

    def test_no_answer_is_never_called_secure(self):
        self.save(False)
        self.save(None, attack="ROBOT")
        self.assertEqual(self.status(), "Unclear")

    def test_one_undecided_tool_does_not_hide_a_clear_answer(self):
        self.save(False, attack="CCS Injection", tool="Nmap")
        self.save(None, attack="CCS Injection", tool="Metasploit")
        self.assertEqual(self.status(), "Secure")

    def test_details(self):
        self.save(True)
        details = self.web.get("/api/server_details/10.0.2.7:443").json
        self.assertEqual(details["attacks"][0]["attack_name"], "RC4")
        self.assertIs(details["attacks"][0]["vulnerable"], True)
        age = datetime.now(timezone.utc) - datetime.fromisoformat(details["attacks"][0]["timestamp"])
        self.assertLess(abs(age.total_seconds()), 5)
        self.assertEqual(self.web.get("/api/server_details/10.0.2.9:443").status_code, 404)

    def test_pages_load(self):
        for page in ("/", "/server/10.0.2.7:443", "/charts/10.0.2.7:443"):
            self.assertEqual(self.web.get(page).status_code, 200, page)
