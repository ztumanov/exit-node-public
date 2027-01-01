import ipaddress,sys,re,socket
host,entry,domain,email=sys.argv[1:]
for addr in (host,entry):
    ip=ipaddress.IPv4Address(addr)
    if not ip.is_global or ip.is_multicast or ip.is_reserved: sys.exit('Public IPv4 required')
if host == entry: sys.exit('Protected address')
if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',domain):sys.exit('Invalid domain')
if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email):sys.exit('ACME email required')
if {i[4][0] for i in socket.getaddrinfo(domain,80)}!={host}:sys.exit('Point A to new server only, remove AAAA and CDN proxy')
