<div align="center">
  <h1>Threat-TLS</h1>
  <p>
    <img src="https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=fff" alt="Python" height="22">
    <img src="https://img.shields.io/badge/HTML-%23E34F26.svg?logo=html5&logoColor=white" alt="HTML" height="22">
    <img src="https://img.shields.io/badge/Flask-000?logo=flask&logoColor=fff" alt="Flask" height="22">
    <img src="https://img.shields.io/badge/SQLite-%2307405e.svg?logo=sqlite&logoColor=white" alt="Sqlite" height="22">
    <img src="https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=fff" alt="Docker" height="22">
  </p>
</div>

Threat-TLS finds servers on your network that still speak weak TLS, and proves it.

1. **Watch.** Suricata or Zeek logs every TLS handshake. Nothing is sent to anyone.
2. **Suspect.** The server's answer (version, cipher suite, extensions, compression) shows which attacks it may be open to.
3. **Confirm.** testssl, nmap, o-saft and Metasploit test the server for exactly those attacks. Each server is tested once a day, however many connections it gets.
4. **Report.** A web page shows every verdict with the evidence behind it. A tool that gives no clear answer is shown as such, never as "secure".

<p align="center"><img src="static/serverDetails.png" alt="Server details" height="400"></p>

## Try it

The [lab](lab/README.md) runs everything in Docker, including two deliberately vulnerable servers:

```bash
cd lab
docker compose up -d --build
docker compose exec client trigger     # open some weak connections
```

Then open <http://localhost:8080>.

## Use it on a real network

Only test servers you are allowed to test. Threat-TLS attacks the servers it finds, so by default it leaves everything
outside the private address ranges alone, such as the websites people visit. Name your own networks with
`--networks 203.0.113.0/24 10.0.0.0/8`.

Run it on a machine that sees the traffic, for example on a mirror port, as a user who can read the sensor's log.

```bash
pip install -r requirements.txt        # and install testssl, nmap, o-saft and Metasploit; missing ones are skipped

suricata -i eth0 --include ids/suricata.yaml -S ids/suricata.rules     # one sensor...
zeek -i eth0 ids/zeek.zeek                                             # ...or the other

python app.py                          # follows Suricata; web page on http://localhost:5000
python app.py --ids Zeek --log /path/to/ssl.log
```

Results are kept in `threat_tls.db`. Without a sensor, test one server directly:

```bash
python core.py --host 10.0.2.7:443                      # everything
python core.py --host 10.0.2.7:443 --attack heartbleed  # one attack
```

`--json JSON/config.json` lists TLS versions and cipher suites you accept. Handshakes that use them are no longer tested for weaknesses of that version or cipher, only for bugs such as Heartbleed.

## What it looks for

| Attack | CVE | Suspected when the server answers with | Tested by |
|---|---|---|---|
| BEAST | CVE-2011-3389 | a CBC cipher in SSLv3 or TLS 1.0 | testssl, o-saft |
| CCS Injection | CVE-2014-0224 | anything older than TLS 1.3 | testssl, nmap, Metasploit |
| CRIME | CVE-2012-4929 | TLS compression | testssl |
| DROWN | CVE-2016-0800 | SSLv2 | testssl, o-saft |
| FREAK | CVE-2015-0204 | an RSA export cipher | testssl |
| Heartbleed | CVE-2014-0160 | the heartbeat extension | testssl, nmap, o-saft, Metasploit |
| Logjam | CVE-2015-4000 | a Diffie-Hellman (DH, DHE) cipher | testssl, nmap |
| Lucky13 | CVE-2013-0169 | a CBC cipher | testssl, o-saft |
| POODLE | CVE-2014-3566 | a CBC cipher in SSLv3 | testssl, nmap, o-saft |
| RC4 | CVE-2013-2566 | an RC4 cipher | testssl, o-saft |
| ROBOT (Bleichenbacher) | CVE-2017-13099 and others | RSA key exchange | testssl, Metasploit |
| Sweet32 | CVE-2016-2183 | a cipher with 64-bit blocks (3DES, DES, RC2, IDEA) | testssl, o-saft |
| Ticketbleed | CVE-2016-9244 | the session ticket extension | testssl, nmap |
| Certificate, incl. ROCA | CVE-2017-15361 | always | Threat-TLS itself: trust, dates, SHA-1, key size, ROCA |

## The code

| File | Job |
|---|---|
| `handshake.py` | reads the sensor logs and decides what is suspicious |
| `cipher_suites.json` | IANA's list of cipher suites, number to name |
| `attacks.py` | runs the tools and reads their verdicts |
| `certificate.py` | checks the certificate |
| `core.py` | ties it together: what to test, and when |
| `app.py`, `templates/` | the web page |
| `ids/` | what to add to Suricata's or Zeek's configuration |
| `lab/` | the Docker lab |

Run the tests with `python -m unittest`.

## Known limits

- It has only been used in the lab so far, not on a real network.
- The lab has no server that is open to FREAK, Logjam, ROBOT or Ticketbleed, so `lab/verify.sh` does not show that those four are found.
- IPv4 only.
- The web page has no login, so by default only the computer it runs on can open it.

## License

This project is licensed under the [MIT License](LICENSE).
