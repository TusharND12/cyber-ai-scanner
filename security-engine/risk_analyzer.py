#!/usr/bin/env python3
"""
Risk Analyzer - Calculates security score and generates recommendations.
Formula: Security Score = 100 - (High*20 + Medium*10 + Low*5)
"""
import sys
import json

def analyze(vulns, attack_results=None):
    high = sum(1 for v in vulns if v.get('severity') == 'High')
    medium = sum(1 for v in vulns if v.get('severity') == 'Medium')
    low = sum(1 for v in vulns if v.get('severity') == 'Low')
    if attack_results:
        high += sum(1 for a in attack_results if a.get('success') and a.get('severity') == 'High')
        medium += sum(1 for a in attack_results if a.get('success') and a.get('severity') == 'Medium')
    score = max(0, min(100, 100 - (high * 20 + medium * 10 + low * 5)))
    if score >= 80:
        level = "Low"
    elif score >= 60:
        level = "Medium"
    elif score >= 40:
        level = "High"
    else:
        level = "Critical"
    recs = []
    vuln_types = {v.get('type') for v in vulns if v.get('type')}
    ar = attack_results or []
    if 'SQL Injection' in vuln_types or any(a.get('attackType') == 'SQL Injection' and a.get('success') for a in ar):
        recs.append("SQL Injection: Use parameterized queries and prepared statements. Never concatenate user input into SQL.")
    if 'Cross-Site Scripting (XSS)' in vuln_types or any(a.get('attackType') == 'XSS' and a.get('success') for a in ar):
        recs.append("XSS: Sanitize user input and encode output. Implement Content-Security-Policy header.")
    if 'Directory Traversal' in vuln_types:
        recs.append("Directory Traversal: Validate file paths. Use allowlists. Do not use user input in path resolution.")
    if 'Missing HTTP Security Headers' in vuln_types:
        recs.append("Security Headers: Add X-Content-Type-Options, X-Frame-Options, HSTS, CSP.")
    if 'Security Misconfiguration' in vuln_types:
        recs.append("Security Misconfiguration: Hide server versions, disable debug mode in production.")
    if 'Weak Authentication' in vuln_types:
        recs.append("Weak Auth: Add autocomplete=off, enforce MFA and strong password policies.")
    for v in vulns:
        if v.get('recommendation') and v['recommendation'] not in recs:
            recs.append(v['recommendation'])
    return {
        "security_score": score,
        "risk_level": level,
        "counts": {"high": high, "medium": medium, "low": low},
        "recommendations": recs[:15]
    }

def main():
    data = sys.stdin.read()
    try:
        obj = json.loads(data)
    except json.JSONDecodeError:
        obj = {}
    vulns = obj.get('vulnerabilities', [])
    attacks = obj.get('attack_results', [])
    out = analyze(vulns, attacks)
    print(json.dumps(out))

if __name__ == "__main__":
    main()
