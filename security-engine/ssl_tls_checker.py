#!/usr/bin/env python3
"""
SSL/TLS Checker - Certificate validity, cipher strength, protocol versions.
"""
import sys
import json
import ssl
import socket
from urllib.parse import urlparse
from datetime import datetime

WEAK_PROTOCOL_NAMES = ['TLSv1.0', 'TLSv1.1', 'SSLv3']
WEAK_CIPHERS = ['RC4', 'DES', '3DES', 'NULL', 'EXPORT', 'MD5', 'RC2']

def check_ssl(url):
    parsed = urlparse(url)
    host = parsed.hostname or parsed.netloc.split(':')[0]
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    if parsed.scheme != 'https':
        return {"ssl_results": [], "cert_info": {}, "protocols": [], "message": "URL is not HTTPS"}

    findings = []
    cert_info = {}
    protocols_tested = []

    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                version = ssock.version()
                cipher = ssock.cipher()

                protocols_tested.append({"protocol": version, "cipher": cipher[0] if cipher else "N/A"})
                cert_info = {
                    "subject": dict(x[0] for x in cert.get('subject', [])),
                    "issuer": dict(x[0] for x in cert.get('issuer', [])),
                    "version": cert.get('version'),
                    "serialNumber": cert.get('serialNumber', '')[:20] + '...'
                }

                not_before = cert.get('notBefore')
                not_after = cert.get('notAfter')
                if not_after:
                    try:
                        expiry = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                        days_left = (expiry - datetime.utcnow()).days
                        cert_info["expires"] = not_after
                        cert_info["days_until_expiry"] = days_left
                        if days_left < 0:
                            findings.append({
                                "type": "Certificate Expired",
                                "severity": "High",
                                "description": f"SSL certificate expired on {not_after}",
                                "recommendation": "Renew the certificate immediately."
                            })
                        elif days_left < 30:
                            findings.append({
                                "type": "Certificate Expiring Soon",
                                "severity": "Medium",
                                "description": f"Certificate expires in {days_left} days ({not_after})",
                                "recommendation": "Plan certificate renewal."
                            })
                    except Exception:
                        pass

                ver_str = str(version)
                weak_protos = ('TLSv1', 'TLSv1.0', 'TLSv1.1', 'SSLv3')
                is_weak = ver_str in weak_protos or (ver_str.startswith('TLSv1.0') or ver_str.startswith('TLSv1.1') or 'SSLv3' in ver_str) and '1.2' not in ver_str and '1.3' not in ver_str
                if version and is_weak:
                    findings.append({
                        "type": "Weak TLS Protocol",
                        "severity": "High",
                        "description": f"Server uses deprecated protocol: {version}",
                        "recommendation": "Disable TLS 1.0/1.1, use TLS 1.2 or 1.3."
                    })

                if cipher and any(w in cipher[0].upper() for w in WEAK_CIPHERS):
                    findings.append({
                        "type": "Weak Cipher Suite",
                        "severity": "Medium",
                        "description": f"Potentially weak cipher in use: {cipher[0]}",
                        "recommendation": "Use strong ciphers (AES-GCM, ChaCha20)."
                    })

    except ssl.SSLError as e:
        findings.append({
            "type": "SSL Error",
            "severity": "High",
            "description": str(e)[:200],
            "recommendation": "Fix SSL configuration and certificate chain."
        })
        cert_info = {"error": str(e)[:150]}
    except Exception as e:
        findings.append({
            "type": "Connection Error",
            "severity": "Medium",
            "description": str(e)[:200],
            "recommendation": "Verify HTTPS is enabled and port 443 is open."
        })
        cert_info = {"error": str(e)[:150]}

    print(json.dumps({
        "ssl_results": findings,
        "cert_info": cert_info,
        "protocols": protocols_tested
    }))

if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    check_ssl(url)
