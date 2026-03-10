#!/usr/bin/env python3
"""
Password Policy Checker - Evaluate password rules (length, complexity, expiry) from form analysis.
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
            return r.read().decode('utf-8', errors='ignore')
    except Exception:
        return ""

def main():
    url = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000"
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    findings = []
    policy = {"min_length": None, "has_complexity": False, "indications": []}

    paths = ['/login', '/signup', '/register', '/signin', '/create-account', '/reset-password']
    for path in paths:
        body = fetch(urljoin(base, path))
        if not body or 'password' not in body.lower():
            continue

        minlen = re.search(r'minlength["\']?\s*[=:]\s*["\']?(\d+)', body, re.I)
        min_length = re.search(r'min[\s_-]?length["\']?\s*[=:]\s*["\']?(\d+)', body, re.I)
        maxlength = re.search(r'maxlength["\']?\s*[=:]\s*["\']?(\d+)', body, re.I)
        pattern = re.search(r'pattern["\']?\s*[=:]\s*["\']([^"\']+)["\']', body, re.I)
        required = 'required' in body.lower() or 'aria-required' in body.lower()

        if minlen or min_length:
            val = (minlen or min_length).group(1)
            policy["min_length"] = int(val)
            policy["indications"].append(f"min length: {val}")
            if int(val) < 8:
                findings.append({
                    "type": "Weak Minimum Length",
                    "severity": "Medium",
                    "description": f"Password min length appears to be {val} - recommend 12+",
                    "recommendation": "Enforce minimum 12 characters."
                })
        else:
            findings.append({
                "type": "No Min Length Enforced",
                "severity": "Low",
                "description": "No client-side min length detected - server should enforce",
                "recommendation": "Enforce minimum 8-12 characters server-side."
            })

        if pattern and any(c in pattern.group(1) for c in ['[A-Z]', '[a-z]', '\\d', '[0-9]']):
            policy["has_complexity"] = True
            policy["indications"].append("complexity rules")
        else:
            findings.append({
                "type": "Complexity Not Enforced",
                "severity": "Low",
                "description": "No visible complexity rules (uppercase, number, symbol)",
                "recommendation": "Require mix of character types."
            })

        if not required:
            findings.append({
                "type": "Password May Not Be Required",
                "severity": "Low",
                "description": "Password field may not be marked required",
                "recommendation": "Ensure password is required for registration/login."
            })

        break

    if not findings:
        findings.append({
            "type": "No Password Form Analyzed",
            "severity": "Info",
            "description": "No signup/login form found for policy analysis",
            "recommendation": "Implement strong password policy (12+ chars, complexity)."
        })

    print(json.dumps({
        "password_policy": policy,
        "findings": findings
    }))

if __name__ == "__main__":
    main()
