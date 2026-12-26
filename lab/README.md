# The Threat-TLS lab

A small network in Docker to try Threat-TLS on, with two servers that are broken on purpose.

| Container | Address | Runs |
|---|---|---|
| `server-nginx` | 10.0.2.7 | nginx 1.24.0 with OpenSSL 1.0.1f: open to Heartbleed, CCS Injection, DROWN, POODLE and more |
| `server-apache` | 10.0.2.5 | Apache 2.4.7 with OpenSSL 1.0.2o: open to CRIME, POODLE, BEAST and more |
| `client` | 10.0.2.6 | OpenSSL 1.0.1f, to open weak connections |
| `sensor` | shares the client's | Suricata, or Zeek: sees every connection the client opens |
| `monitor` | 10.0.2.8 | Threat-TLS with testssl, nmap, o-saft and Metasploit |

## Run it

```bash
docker compose up -d --build           # the first time takes 5 to 10 minutes
docker compose exec client trigger     # open the weak connections
docker compose down                    # stop; add -v to forget the results
```

The verdicts come in on <http://localhost:8080>.

`trigger` takes an optional kind (`cbc`, `heartbleed`, `rc4`, `dhe`, `ssl2`, `compression`) and server address.
`./verify.sh` opens all of them and checks that every tool reaches the right verdicts. It takes about 90 seconds.

To use Zeek instead of Suricata, set this first; every command above then works the same:

```bash
export COMPOSE_FILE=docker-compose.yml:zeek.yml
```

Tested on an Intel Mac. On Windows, run these commands in WSL.

## Safety

Both servers are **deliberately vulnerable**. They sit on an internal Docker network, without a route to the internet or
your own network and without published ports. The web page has no login, so it is only reachable from this computer.
