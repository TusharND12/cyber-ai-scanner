/**
 * Compliance Mapper - Map vulnerabilities/findings to PCI-DSS, GDPR, HIPAA, ISO 27001
 */
const COMPLIANCE_FRAMEWORKS = {
  'PCI-DSS': {
    name: 'Payment Card Industry Data Security Standard',
    controls: {
      '6.5.1': { title: 'Injection flaws (SQLi, XSS)', vulns: ['SQL Injection', 'Cross-Site Scripting (XSS)', 'XSS'] },
      '6.5.2': { title: 'Weak cryptography', vulns: ['Weak TLS Protocol', 'Weak Cipher Suite'] },
      '6.5.4': { title: 'Insecure communications', vulns: ['Certificate Expired', 'Certificate Expiring Soon', 'Missing HTTP Security Headers'] },
      '8.2.1': { title: 'Strong authentication', vulns: ['Weak Authentication', 'Password Autocomplete', 'Lockout Policy Unclear'] },
      '6.5.9': { title: 'Access control failures', vulns: ['Directory Traversal', 'Dangerous HTTP Method'] },
    },
  },
  'GDPR': {
    name: 'General Data Protection Regulation',
    controls: {
      'Art 32': { title: 'Security of processing', vulns: ['SQL Injection', 'XSS', 'Weak Authentication', 'Missing HTTP Security Headers'] },
      'Art 25': { title: 'Data protection by design', vulns: ['Security Misconfiguration', 'Directory Traversal'] },
    },
  },
  'HIPAA': {
    name: 'Health Insurance Portability and Accountability Act',
    controls: {
      '164.312(e)(1)': { title: 'Transmission security', vulns: ['Weak TLS Protocol', 'Certificate Expired', 'Weak Cipher Suite'] },
      '164.312(a)(1)': { title: 'Access control', vulns: ['Weak Authentication', 'Directory Traversal', 'Lockout Policy Unclear'] },
      '164.312(c)(1)': { title: 'Integrity controls', vulns: ['SQL Injection', 'XSS'] },
    },
  },
  'ISO 27001': {
    name: 'ISO/IEC 27001:2022',
    controls: {
      'A.8.24': { title: 'Use of cryptography', vulns: ['Weak TLS Protocol', 'Weak Cipher Suite'] },
      'A.8.3': { title: 'User access management', vulns: ['Weak Authentication', 'Lockout Policy Unclear', 'Password Autocomplete'] },
      'A.8.25': { title: 'Secure development', vulns: ['SQL Injection', 'XSS', 'Directory Traversal'] },
      'A.8.22': { title: 'Segregation of networks', vulns: ['Dangerous HTTP Method', 'HTTP TRACE Enabled'] },
    },
  },
};

function mapToCompliance(allFindings = []) {
  const types = new Set(allFindings.map(f => f.type || f.attackType || ''));
  const result = {};

  for (const [framework, data] of Object.entries(COMPLIANCE_FRAMEWORKS)) {
    result[framework] = {
      name: data.name,
      impacted: [],
      status: 'Compliant',
    };

    for (const [controlId, control] of Object.entries(data.controls)) {
      const matched = control.vulns.some(v => [...types].some(t => t && t.includes(v) || v.includes(t)));
      if (matched) {
        result[framework].impacted.push({
          control: controlId,
          title: control.title,
          finding: 'Vulnerability may affect this control',
        });
        result[framework].status = 'Non-Compliant';
      }
    }
  }

  return result;
}

export { mapToCompliance, COMPLIANCE_FRAMEWORKS };
