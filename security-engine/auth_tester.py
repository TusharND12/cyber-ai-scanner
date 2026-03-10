#!/usr/bin/env python3
"""
Authentication Testing - Lockout policies, session handling, weak password indicators.
"""
import sys
import json
import ssl
import re
import urllib.request
from urllib.parse import urljoin, urlparse

ssl._create_default_https_context = ssl._create_unverified_context

def fetch(url, timeout=8):
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'SecurityScanner/1.0'})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode('utf-8', errors='ignore'), r.getcode(), dict(r.headers)
    except Exception as e:
        return str(e), 0, {}

def main():
    url = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000"
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    findings = []

    login_paths = ['/login', '/signin', '/admin', '/admin/login', '/auth/login']
    for path in login_paths:
        u = urljoin(base, path)
        body, code, headers = fetch(u)
        if code and code < 500 and 'password' in body.lower():
            findings.append({
                "type": "Login Form Detected",
                "severity": "Info",
                "path": path,
                "description": f"Login form found at {path}",
                "recommendation": "Verify lockout policy, MFA, and session security."
            })

            if 'maxattempts' not in body.lower() and 'lockout' not in body.lower() and 'rate' not in body.lower():
                findings.append({
                    "type": "Lockout Policy Unclear",
                    "severity": "Medium",
                    "path": path,
                    "description": "No visible lockout/rate-limit indicators - brute force may be possible",
                    "recommendation": "Implement account lockout after failed attempts."
                })

            if 'autocomplete="off"' not in body and 'autocomplete=off' not in body:
                findings.append({
                    "type": "Password Autocomplete",
                    "severity": "Low",
                    "path": path,
                    "description": "Password field may have autocomplete enabled",
                    "recommendation": "Add autocomplete='off' to password fields."
                })

            set_cookie = headers.get('Set-Cookie', '') or headers.get('set-cookie', '')
            if set_cookie and 'httponly' not in set_cookie.lower() and 'HttpOnly' not in set_cookie:
                findings.append({
                    "type": "Session Cookie Without HttpOnly",
                    "severity": "Medium",
                    "path": path,
                    "description": "Cookies may lack HttpOnly flag - XSS could steal session",
                    "recommendation": "Set HttpOnly and Secure on session cookies."
                })
            break

    if not findings:
        findings.append({
            "type": "No Login Form Found",
            "severity": "Info",
            "description": "No login forms detected on common paths",
            "recommendation": "N/A"
        })

    print(json.dumps({"auth_findings": findings}))

if __name__ == "__main__":
    main()
