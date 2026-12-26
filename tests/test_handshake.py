import json
import unittest

from handshake import HEARTBEAT, SESSION_TICKET, Handshake, from_suricata, from_zeek

ALWAYS = {"Certificate", "CCS Injection"}


def suspects(version, cipher="", extensions=(), compression=False, **allowed):
    seen = Handshake("10.0.2.6", "10.0.2.7", 443, version, cipher, frozenset(extensions), compression)
    return seen.suspected_attacks(**allowed)


class SuspectedAttacks(unittest.TestCase):
    """What a server's answer gives away."""

    def test_sslv3_with_3des(self):
        self.assertEqual(suspects("SSLv3", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
                         ALWAYS | {"BEAST", "Lucky13", "POODLE", "ROBOT", "Sweet32"})

    def test_heartbeat_extension(self):
        self.assertIn("Heartbleed", suspects("TLSv12", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", [HEARTBEAT]))

    def test_rc4(self):
        self.assertEqual(suspects("TLSv12", "TLS_ECDHE_RSA_WITH_RC4_128_SHA"), ALWAYS | {"RC4"})

    def test_other_weaknesses(self):
        self.assertEqual(suspects("SSLv2"), {"DROWN"})
        self.assertIn("CRIME", suspects("TLSv12", compression=True))
        self.assertIn("Ticketbleed", suspects("TLSv12", extensions=[SESSION_TICKET]))
        self.assertIn("FREAK", suspects("TLSv10", "TLS_RSA_EXPORT_WITH_RC4_40_MD5"))
        self.assertIn("Logjam", suspects("TLSv12", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"))

    def test_modern_servers_are_left_alone(self):
        self.assertEqual(suspects("TLSv13", "TLS_AES_256_GCM_SHA384"), {"Certificate"})
        self.assertEqual(suspects("TLSv12", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), ALWAYS)

    def test_beast_needs_an_old_version(self):
        self.assertIn("BEAST", suspects("TLSv10", "TLS_RSA_WITH_AES_128_CBC_SHA"))
        self.assertNotIn("BEAST", suspects("TLSv11", "TLS_RSA_WITH_AES_128_CBC_SHA"))

    def test_allow_list_silences_weak_ciphers_but_not_bugs(self):
        cipher = "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
        self.assertEqual(suspects("TLSv12", cipher, [HEARTBEAT], allowed_ciphers={cipher}), ALWAYS | {"Heartbleed"})


class ReadingLogs(unittest.TestCase):
    def suricata(self, fingerprint):
        return from_suricata(json.dumps({
            "event_type": "tls", "src_ip": "10.0.2.6", "src_port": 50000, "dest_ip": "10.0.2.7", "dest_port": 443,
            "tls": {"version": "TLS 1.2", "ja3s": {"hash": "0", "string": fingerprint}},
        }))

    def test_both_sensors_describe_the_same_handshake_alike(self):
        zeek = from_zeek(json.dumps({
            "id.orig_h": "10.0.2.6", "id.resp_h": "10.0.2.7", "id.resp_p": 443, "version": "TLSv12",
            "cipher": "TLS_ECDHE_RSA_WITH_RC4_128_SHA", "ssl_server_exts": [65281, 11, 35, 15], "comp_method": 0,
        }))
        self.assertEqual(self.suricata("771,49169,65281-11-35-15"), zeek)

    def test_no_extensions(self):
        self.assertEqual(self.suricata("768,10,").extensions, frozenset())

    def test_tls13_is_recognised_by_its_extension(self):
        self.assertEqual(self.suricata("771,4865,43-51").version, "TLSv13")

    def test_unfinished_handshakes_are_skipped(self):
        self.assertIsNone(from_suricata('{"event_type": "tls", "tls": {"version": "UNDETERMINED"}}'))
        self.assertIsNone(from_zeek('{"id.orig_h": "10.0.2.6", "id.resp_h": "10.0.2.7", "id.resp_p": 443}'))

    def test_tls_over_udp_is_skipped(self):
        self.assertIsNone(from_zeek(json.dumps({
            "id.orig_h": "10.0.2.6", "id.resp_h": "10.0.2.7", "id.resp_p": 443, "version": "DTLSv12",
        })))

    def test_suricata_alerts_name_the_server_as_source(self):
        event = {"event_type": "alert", "src_ip": "10.0.2.7", "src_port": 443, "dest_ip": "10.0.2.6",
                 "dest_port": 50000, "alert": {"signature_id": 1}}
        seen = from_suricata(json.dumps(event))
        self.assertEqual((seen.ip, seen.port, seen.client, seen.version), ("10.0.2.7", 443, "10.0.2.6", "SSLv2"))
        event["alert"]["signature_id"] = 2
        self.assertTrue(from_suricata(json.dumps(event)).compression)
        event["alert"]["signature_id"] = 999
        self.assertIsNone(from_suricata(json.dumps(event)))
