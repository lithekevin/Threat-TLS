import datetime
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa

import certificate

NOW = datetime.datetime.now(datetime.timezone.utc)


def make_certificate(days=30, bits=2048):
    key = rsa.generate_private_key(65537, bits)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(NOW - datetime.timedelta(60))
            .not_valid_after(NOW + datetime.timedelta(days)).sign(key, hashes.SHA256()))


class CertificateTest(unittest.TestCase):
    def problems(self, **options):
        with mock.patch.object(certificate, "fetch", return_value=make_certificate(**options)):
            return " ".join(certificate.certificate_problems("10.0.2.7", 443))

    def test_healthy(self):
        self.assertEqual(self.problems(), "")

    def test_expired(self):
        self.assertIn("expired", self.problems(days=-1))

    def test_short_key(self):
        self.assertIn("1024 bits", self.problems(bits=1024))

    def test_roca(self):
        product = 1
        for prime in certificate.ROCA_PRIMES:
            product *= prime
        self.assertTrue(certificate.is_roca(pow(65537, 12345, product) + product * 2**200))  # how those chips make keys
        self.assertFalse(certificate.is_roca(rsa.generate_private_key(65537, 2048).public_key().public_numbers().n))
