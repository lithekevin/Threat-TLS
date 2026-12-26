#!/bin/bash
# Opens weak TLS connections, so the sensor has something to notice.
# Usage: trigger [cbc|heartbleed|rc4|dhe|ssl2|compression|all] [server ...]
kind=${1:-all}; shift
servers=("$@"); [ ${#servers[@]} -eq 0 ] && servers=(10.0.2.7 10.0.2.5)
connect() { # name, server, s_client options...
  [ "$kind" = "$1" ] || [ "$kind" = all ] || return
  local name=$1 ip=$2 openssl=openssl; shift 2
  [ "$name" = compression ] && openssl="env LD_LIBRARY_PATH=/usr/local/lib/openssl-with-zlib openssl-with-zlib"
  local result; result=$($openssl s_client -connect "$ip:443" "$@" </dev/null 2>&1 \
    | awk '/^ +Protocol  *:/{p=$3} /^ +Cipher  *:/{c=$3} /^Compression: zlib/{z=" +compression"}
           END{print (c == "" || c == "0000") ? "refused by the server" : p " " c z}')
  printf '%-12s %-9s %s\n' "$name" "$ip" "$result"
}
for ip in "${servers[@]}"; do
  connect cbc "$ip" -cipher DES-CBC3-SHA -ssl3          # LUCKY13 SWEET32 CCS ROBOT POODLE BEAST
  connect heartbleed "$ip" -cipher DES-CBC3-SHA         # HEARTBLEED
  connect rc4 "$ip" -cipher ECDHE-RSA-RC4-SHA           # RC4
  connect dhe "$ip" -cipher DHE-RSA-AES256-SHA          # LOGJAM
  connect ssl2 "$ip" -ssl2                              # DROWN
  connect compression "$ip" -cipher AES128-SHA          # CRIME
done
