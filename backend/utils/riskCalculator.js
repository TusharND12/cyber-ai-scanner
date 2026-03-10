/**
 * Security Risk Calculator
 * Formula: Score = 100 - (High*20 + Medium*10 + Low*5)
 */
function scoreFromCounts(high, medium, low) {
  return Math.max(0, Math.min(100, 100 - (high * 20 + medium * 10 + low * 5)));
}
function riskLevelFromScore(score) {
  if (score < 40) return 'Critical';
  if (score < 60) return 'High';
  if (score < 80) return 'Medium';
  return 'Low';
}
export function calculateRisk(vulnerabilities = [], attackResults = [], extraFindings = null) {
  extraFindings = extraFindings || {};
  const allVulns = [
    ...vulnerabilities,
    ...(extraFindings.ssl_results || []),
    ...(extraFindings.http_findings || []),
    ...(extraFindings.auth_findings || []),
    ...(extraFindings.password_findings || []).map(f => ({ severity: f.severity }))
  ];
  let high = allVulns.filter(v => v.severity === 'High').length;
  let medium = allVulns.filter(v => v.severity === 'Medium').length;
  let low = allVulns.filter(v => v.severity === 'Low').length;

  const scoreBeforeAttack = scoreFromCounts(high, medium, low);
  const riskLevelBefore = riskLevelFromScore(scoreBeforeAttack);

  for (const a of attackResults) {
    if (a.success && a.severity === 'High') high++;
    if (a.success && a.severity === 'Medium') medium++;
  }

  let score = scoreFromCounts(high, medium, low);
  if (attackResults.length >= 4) {
    const attackPenalty = 12;
    score = Math.max(0, Math.min(score, scoreBeforeAttack - attackPenalty));
  }

  const riskLevel = riskLevelFromScore(score);

  const recommendations = [];
  const vulnTypes = new Set(vulnerabilities.map(v => v.type));
  const attackTypes = new Set((attackResults || []).filter(a => a.success).map(a => a.attackType));

  if (vulnTypes.has('SQL Injection') || attackTypes.has('SQL Injection')) {
    recommendations.push('SQL Injection: Use parameterized queries and prepared statements. Never concatenate user input into SQL.');
  }
  if (vulnTypes.has('Cross-Site Scripting (XSS)') || attackTypes.has('XSS')) {
    recommendations.push('XSS: Sanitize user input and encode output. Implement Content-Security-Policy header.');
  }
  if (vulnTypes.has('Directory Traversal') || attackTypes.has('Directory Traversal')) {
    recommendations.push('Directory Traversal: Validate file paths. Use allowlists. Do not use user input in path resolution.');
  }
  if (vulnTypes.has('Missing HTTP Security Headers')) {
    recommendations.push('Security Headers: Add X-Content-Type-Options, X-Frame-Options, HSTS, CSP.');
  }
  if (vulnTypes.has('Security Misconfiguration')) {
    recommendations.push('Security Misconfiguration: Hide server versions, disable debug mode in production.');
  }
  if (vulnTypes.has('Weak Authentication')) {
    recommendations.push('Weak Auth: Add autocomplete=off, enforce MFA and strong password policies.');
  }
  for (const v of vulnerabilities) {
    if (v.recommendation && !recommendations.includes(v.recommendation)) {
      recommendations.push(v.recommendation);
    }
  }

  return {
    security_score: score,
    security_score_before_attack: scoreBeforeAttack,
    risk_level: riskLevel,
    risk_level_before_attack: riskLevelBefore,
    recommendations: recommendations.slice(0, 15)
  };
}
