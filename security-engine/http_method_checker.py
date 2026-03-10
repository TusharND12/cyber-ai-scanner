#!/usr/bin/env python3
"""
HTTP Method Checker - Detect dangerous methods (PUT, DELETE, TRACE, etc.)
"""
import sys
import json
import ssl
import urllib.request
from urllib.parse import urlparse

ssl._create_default_https_context = ssl._create_unverified_context

DANGEROUS_METHODS = ['PUT', 'DELETE', 'TRACE', 'CONNECT', 'PATCH']
SAFE_METHODS = ['GET', 'POST', 'HEAD', 'OPTIONS']

def do_request(url, method='GET', timeout=8):
    try:
        req = urllib.request.Request(url, method=method, headers={'User-Agent': 'SecurityScanner/1.0'})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.getcode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers) if e.headers else {}
    except Exception as e:
        return 0, {'error': str(e)[:100]}

def main():
    url = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000"
    findings = []
    allowed = []

    try:
        code, headers = do_request(url, 'OPTIONS')
        allow = headers.get('Allow', '') or headers.get('allow', '')
        if allow:
            allowed = [m.strip().upper() for m in allow.split(',')]
        else:
            for m in SAFE_METHODS + DANGEROUS_METHODS:
                code, _ = do_request(url, m)
                if code not in (0, 405, 501):
                    allowed.append(m)
    except Exception:
        pass

    for method in DANGEROUS_METHODS:
        if method in allowed:
            if method == 'TRACE':
                findings.append({
                    "type": "HTTP TRACE Enabled",
                    "severity": "Medium",
                    "description": "TRACE method is enabled - can enable Cross-Site Tracing (XST) attacks",
                    "recommendation": "Disable TRACE method on the server."
                })
            else:
                findings.append({
                    "type": f"Dangerous HTTP Method: {method}",
                    "severity": "Medium",
                    "description": f"HTTP {method} is enabled - may allow modification/deletion of resources",
                    "recommendation": f"Restrict {method} to authenticated/admin paths or disable if unused."
                })

    if not allowed and not findings:
        allowed = ['GET', 'POST']

    print(json.dumps({
        "http_methods": {
            "allowed": list(set(allowed)) if allowed else ["GET", "POST"],
            "dangerous_detected": [m for m in DANGEROUS_METHODS if m in allowed]
        },
        "findings": findings
    }))

if __name__ == "__main__":
    main()
