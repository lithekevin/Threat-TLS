"""Looks for problems in the certificate a server presents."""
import datetime
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

# RSA keys made by Infineon chips with the ROCA bug (CVE-2017-15361) are a power of 65537 modulo every
# one of these primes. A healthy key has a chance of 1 in 239 million to look the same.
ROCA_PRIMES = [n for n in range(3, 168) if all(n % d for d in range(2, n))]


def certificate_problems(ip, port):
    problems = []
    try:
        fetch(ip, port, ssl.CERT_REQUIRED)
    except ssl.SSLCertVerificationError as error:
        problems.append(f"not trusted: {error.verify_message}")
    certificate = fetch(ip, port, ssl.CERT_NONE)

    now = datetime.datetime.now(datetime.timezone.utc)
    if certificate.not_valid_after_utc < now:
        problems.append(f"expired on {certificate.not_valid_after_utc:%Y-%m-%d}")
    if certificate.not_valid_before_utc > now:
        problems.append(f"not valid before {certificate.not_valid_before_utc:%Y-%m-%d}")
    algorithm = certificate.signature_hash_algorithm
    if algorithm and algorithm.name in ("md5", "sha1"):
        problems.append(f"signed with {algorithm.name.upper()}, which can be forged")
    key = certificate.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < 2048:
            problems.append(f"RSA key of only {key.key_size} bits")
        if is_roca(key.public_numbers().n):
            problems.append("RSA key has the ROCA fingerprint (CVE-2017-15361)")
    return problems


def fetch(ip, port, verify_mode):
    """Connects and returns the certificate. Accepts old protocols, since old servers are the point."""
    context = ssl.create_default_context()
    context.check_hostname = False  # only the address is known, not the name the client asked for
    context.verify_mode = verify_mode
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    context.set_ciphers("ALL:@SECLEVEL=0")
    with socket.create_connection((ip, port), timeout=10) as connection, context.wrap_socket(connection) as tls:
        return x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))


def is_roca(modulus):
    return all(modulus % prime in {pow(65537, power, prime) for power in range(prime)} for prime in ROCA_PRIMES)
