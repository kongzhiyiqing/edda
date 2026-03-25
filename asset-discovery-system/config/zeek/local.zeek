# Local Zeek tweaks live here

# JSON logs — easier to parse downstream
redef LogAscii::use_json = T;

# usual suspects — load common protocols
@load base/protocols/conn
@load base/protocols/http
@load base/protocols/ssh
@load base/protocols/dns
@load base/protocols/ssl
@load base/protocols/smb

# known_hosts / known_services — handy for asset enrichment
@load policy/protocols/conn/known-hosts
@load policy/protocols/conn/known-services
