# zeek -i eth0 ids/zeek.zeek
# Threat-TLS reads ssl.log: JSON, with the server's extensions and compression method.
@load protocols/ssl/ssl-log-ext

redef LogAscii::use_json = T;
redef record SSL::Info$comp_method += { &log };
