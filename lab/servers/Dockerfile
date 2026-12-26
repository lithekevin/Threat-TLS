# syntax=docker/dockerfile:1
# Two servers that are broken on purpose, and a client old enough to open weak connections to them.
#   nginx   nginx 1.24.0 with OpenSSL 1.0.1f
#   apache  Apache 2.4.7 with OpenSSL 1.0.2o
#   client  openssl s_client 1.0.1f
# DELIBERATELY VULNERABLE. Keep these on the internal lab network only.

FROM ubuntu:14.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential libpcre3-dev zlib1g-dev
WORKDIR /src

FROM build AS openssl-102o
ADD --checksum=sha256:ec3f5c9714ba0fd45cb4e087301eb1336c317e0d20b575a125050470e8089e4d \
    https://www.openssl.org/source/old/1.0.2/openssl-1.0.2o.tar.gz /src/
RUN tar xzf openssl-1.0.2o.tar.gz && cd openssl-1.0.2o \
 && ./config --prefix=/usr/local/ssl shared zlib && make && make install_sw

FROM build AS nginx-build
ADD --checksum=sha256:77a2541637b92a621e3ee76776c8b7b40cf6d707e69ba53a940283e30ff2f55d \
    https://nginx.org/download/nginx-1.24.0.tar.gz /src/
ADD --checksum=sha256:6cc2a80b17d64de6b7bac985745fdaba971d54ffd7d38d3556f998d7c0c9cb5a \
    https://www.openssl.org/source/old/1.0.1/openssl-1.0.1f.tar.gz /src/
RUN tar xzf nginx-1.24.0.tar.gz && tar xzf openssl-1.0.1f.tar.gz && cd nginx-1.24.0 \
 && ./configure --with-http_ssl_module --with-openssl=/src/openssl-1.0.1f && make && make install

FROM ubuntu:14.04 AS nginx
RUN apt-get update && apt-get install -y --no-install-recommends libpcre3 zlib1g openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=nginx-build /usr/local/nginx /usr/local/nginx
COPY nginx.conf /usr/local/nginx/conf/nginx.conf
# A throwaway certificate that is weak on purpose: self-signed, with a SHA-1 signature.
RUN openssl req -x509 -newkey rsa:2048 -sha1 -nodes -days 3650 -subj /CN=localhost \
        -keyout /usr/local/nginx/conf/cert.key -out /usr/local/nginx/conf/cert.pem \
 && /usr/local/nginx/sbin/nginx -t
HEALTHCHECK --start-period=1m --start-interval=1s --interval=5m CMD bash -c '</dev/tcp/127.0.0.1/443'
CMD ["/usr/local/nginx/sbin/nginx", "-g", "daemon off;"]

FROM ubuntu:14.04 AS apache
RUN apt-get update && apt-get install -y --no-install-recommends apache2 zlib1g openssl \
 && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /etc/ssl/lab && openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
        -subj "/C=TO/ST=TO/L=TO/O=TO/OU=TO/CN=www.example.com" \
        -keyout /etc/ssl/lab/server.key -out /etc/ssl/lab/server.crt
# Makes the loader find OpenSSL 1.0.2o before Ubuntu's own, patched 1.0.1f.
COPY --from=openssl-102o /usr/local/ssl /usr/local/ssl
RUN echo /usr/local/ssl/lib > /etc/ld.so.conf.d/000-openssl-1.0.2o.conf && ldconfig
COPY apache-site.conf /etc/apache2/sites-available/000-default.conf
RUN a2enmod ssl && apache2ctl configtest
HEALTHCHECK --start-period=1m --start-interval=1s --interval=5m CMD bash -c '</dev/tcp/127.0.0.1/443'
CMD ["apache2ctl", "-D", "FOREGROUND"]

FROM ubuntu:14.04 AS client
RUN apt-get update && apt-get install -y --no-install-recommends zlib1g && rm -rf /var/lib/apt/lists/*
# The openssl program that nginx's build compiles from the same 1.0.1f source...
COPY --from=nginx-build /src/openssl-1.0.1f/.openssl/bin/openssl /usr/local/bin/openssl
# ...and Apache's 1.0.2o, which can also offer TLS compression.
COPY --from=openssl-102o /usr/local/ssl/bin/openssl /usr/local/bin/openssl-with-zlib
COPY --from=openssl-102o /usr/local/ssl/lib/lib*.so.1.0.0 /usr/local/lib/openssl-with-zlib/
COPY --chmod=755 trigger.sh /usr/local/bin/trigger
ENV OPENSSL_CONF=/dev/null
CMD ["sleep", "infinity"]
