#!/usr/bin/env python3
"""
Subdomain Discovery - Enumerate subdomains via DNS.
"""
import sys
import json
import socket

COMMON_SUBDOMAINS = [
    'www', 'mail', 'ftp', 'admin', 'api', 'dev', 'staging', 'test', 'portal',
    'secure', 'vpn', 'cdn', 'static', 'assets', 'blog', 'shop', 'store',
    'support', 'help', 'beta', 'alpha', 'm', 'mobile', 'app', 'dashboard',
    'login', 'auth', 'git', 'ssh', 'smtp', 'pop', 'imap', 'webmail', 'cpanel',
    'panel', 'admin', 'administrator', 'backup', 'db', 'database', 'mysql'
]

def resolve(domain):
    try:
        socket.gethostbyname(domain)
        return True
    except (socket.gaierror, socket.timeout, OSError):
        return False

def main():
    url = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    from urllib.parse import urlparse
    parsed = urlparse(url)
    base_domain = (parsed.hostname or parsed.netloc.split(':')[0]).lower()
    if not base_domain:
        print(json.dumps({"subdomains": [], "base_domain": ""}))
        return

    found = []
    for sub in COMMON_SUBDOMAINS[:30]:
        full = f"{sub}.{base_domain}"
        if resolve(full):
            found.append(full)

    print(json.dumps({
        "base_domain": base_domain,
        "subdomains": found,
        "count": len(found)
    }))

if __name__ == "__main__":
    main()
