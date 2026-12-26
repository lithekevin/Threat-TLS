#!/bin/bash
# Opens the weak connections and checks that Threat-TLS reaches the right verdicts.
cd "$(dirname "$0")" || exit 1
docker compose up -d --wait && docker compose restart monitor && docker compose up -d --wait || exit 1   # a restart makes it test everything again
since=$(docker compose exec -T monitor date +%s)
docker compose exec -T client trigger all
exec docker compose exec -T monitor python -m lab.monitor.verify "$since"
