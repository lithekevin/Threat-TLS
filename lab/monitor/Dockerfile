# syntax=docker/dockerfile:1
# Threat-TLS and the tools it calls. testssl, o-saft and Metasploit are pinned to exact release commits.
# Build context: the repository root.

FROM python:3.12-slim-bookworm AS tools
RUN apt-get update && apt-get install -y --no-install-recommends \
        git build-essential ruby ruby-dev bundler \
        libpq-dev libpcap-dev libsqlite3-dev libyaml-dev libssl-dev libffi-dev zlib1g-dev
RUN fetch() { git init -q "/opt/$2" && cd "/opt/$2" \
           && git fetch -q --depth 1 "https://github.com/$1.git" "$3" && git checkout -q FETCH_HEAD && rm -rf .git; } \
 && fetch testssl/testssl.sh          testssl    30e0c8418a29a3670aef218fe35962f29c4bc892 \
 && fetch OWASP/O-Saft                o-saft     d94331e47b15f74e21668433b8daffb2878c5f6d \
 && fetch rapid7/metasploit-framework metasploit 8b0acd2982055b9481acacf760524b45609f5497
RUN cd /opt/metasploit \
 && bundle config set --local deployment true \
 && bundle config set --local without 'development test coverage' \
 && bundle install --jobs 2 \
 && rm -rf documentation docs external spec test vendor/bundle/ruby/*/cache

FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap openssl procps bsdextrautils bind9-dnsutils \
        libnet-ssleay-perl libio-socket-ssl-perl libnet-dns-perl \
        ruby libpq5 libpcap0.8 libsqlite3-0 \
 && gem install --no-document bundler:2.5.10 \
 && rm -rf /var/lib/apt/lists/*   # bundler: the version Metasploit's lock file asks for
COPY requirements.txt /tmp/requirements.txt
# gmpy2 is needed by Metasploit's ROBOT module
RUN pip install --no-cache-dir -r /tmp/requirements.txt gmpy2==2.2.1
COPY --from=tools /opt /opt
RUN ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl \
 && ln -s /opt/metasploit/msfconsole /usr/local/bin/msfconsole \
 && printf '#!/bin/sh\nexec /opt/o-saft/o-saft.pl "$@"\n' > /usr/local/bin/o-saft && chmod +x /usr/local/bin/o-saft \
 && msfconsole -q -x exit   # first start builds Metasploit's module index

WORKDIR /opt/threat-tls
COPY *.py cipher_suites.json ./
COPY static static
COPY templates templates
COPY tests tests
COPY lab/monitor/verify.py lab/monitor/
ENV THREAT_TLS_DB=sqlite:////data/threat_tls.db PYTHONUNBUFFERED=1
RUN mkdir /data
EXPOSE 5000
HEALTHCHECK --start-period=1m --start-interval=1s --interval=5m \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/server_statuses')"
ENTRYPOINT ["python", "app.py", "--listen", "0.0.0.0"]
