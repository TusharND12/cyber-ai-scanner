import express from 'express';
import ScanReport from '../models/ScanReport.js';
import { runPythonScript } from '../utils/pythonRunner.js';
import { calculateRisk } from '../utils/riskCalculator.js';
import { mapToCompliance } from '../utils/complianceMapper.js';

const router = express.Router();

const SECURITY_ENGINE_PATH = process.env.SECURITY_ENGINE_PATH || '../security-engine';

router.post('/', async (req, res) => {
  const startTime = Date.now();
  const { url } = req.body;

  if (!url) {
    return res.status(400).json({ error: 'URL is required' });
  }

  let cleanUrl = url.trim();
  if (!cleanUrl.startsWith('http://') && !cleanUrl.startsWith('https://')) {
    cleanUrl = 'http://' + cleanUrl;
  }

  try {
    const [vulnResult, networkResult, malwareResult, sslResult, httpResult, authResult, subResult, pwResult] = await Promise.all([
      runPythonScript('vulnerability_scanner.py', [cleanUrl]).catch(e => ({ vulnerabilities: [], error: e.message })),
      runPythonScript('network_scanner.py', [cleanUrl]).catch(e => ({ ports: [], error: e.message })),
      runPythonScript('malware_analyzer.py', [cleanUrl]).catch(e => ({ malware_findings: [], error: e.message })),
      runPythonScript('ssl_tls_checker.py', [cleanUrl]).catch(e => ({ ssl_results: [], cert_info: {}, protocols: [], error: e.message })),
      runPythonScript('http_method_checker.py', [cleanUrl]).catch(e => ({ http_methods: {}, findings: [], error: e.message })),
      runPythonScript('auth_tester.py', [cleanUrl]).catch(e => ({ auth_findings: [], error: e.message })),
      runPythonScript('subdomain_discovery.py', [cleanUrl]).catch(e => ({ subdomains: [], base_domain: '', count: 0, error: e.message })),
      runPythonScript('password_policy_checker.py', [cleanUrl]).catch(e => ({ password_policy: {}, findings: [], error: e.message }))
    ]);

    const vulnerabilities = vulnResult.vulnerabilities || [];
    const attack_results = [];
    const network_ports = networkResult.ports || [];
    const malware_findings = malwareResult.malware_findings || [];
    const sslResults = sslResult.ssl_results || [];
    const httpMethods = httpResult.http_methods || { allowed: [], dangerous_detected: [], findings: [] };
    const authFindings = authResult.auth_findings || [];
    const subdomains = {
      base_domain: subResult.base_domain || '',
      list: subResult.subdomains || [],
      count: subResult.count || 0
    };
    const passwordPolicy = {
      policy: pwResult.password_policy || {},
      findings: pwResult.findings || []
    };

    const allFindings = [
      ...vulnerabilities.map(v => ({ type: v.type, severity: v.severity })),
      ...sslResults,
      ...(httpResult.findings || []),
      ...authFindings,
      ...passwordPolicy.findings
    ];
    const compliance = mapToCompliance(allFindings);

    const riskResult = calculateRisk(vulnerabilities, attack_results, {
      ssl_results: sslResults,
      http_findings: httpResult.findings || [],
      auth_findings: authFindings,
      password_findings: passwordPolicy.findings || []
    });

    const report = new ScanReport({
      url: cleanUrl,
      vulnerabilities,
      network_results: network_ports,
      attack_results,
      malware_analysis: malware_findings,
      ssl_tls: {
        results: sslResults,
        cert_info: sslResult.cert_info || {},
        protocols: sslResult.protocols || [],
        message: sslResult.message || null
      },
      http_methods: httpMethods,
      auth_findings: authFindings,
      subdomains,
      password_policy: passwordPolicy,
      compliance,
      security_score: riskResult.security_score ?? 70,
      security_score_before_attack: riskResult.security_score_before_attack ?? riskResult.security_score ?? 70,
      risk_level: riskResult.risk_level ?? 'Medium',
      risk_level_before_attack: riskResult.risk_level_before_attack ?? riskResult.risk_level ?? 'Medium',
      recommendations: riskResult.recommendations ?? [],
      metadata: {
        scan_duration_ms: Date.now() - startTime,
        timestamp: new Date()
      }
    });

    await report.save();

    res.json({
      id: report._id,
      url: cleanUrl,
      vulnerabilities,
      network_scan: network_ports,
      attack_results,
      malware_analysis: malware_findings,
      ssl_tls: report.ssl_tls,
      http_methods: report.http_methods,
      auth_findings: report.auth_findings,
      subdomains: report.subdomains,
      password_policy: report.password_policy,
      compliance: report.compliance,
      security_score: report.security_score,
      security_score_before_attack: report.security_score_before_attack ?? report.security_score,
      risk_level: report.risk_level,
      risk_level_before_attack: report.risk_level_before_attack ?? report.risk_level,
      recommendations: report.recommendations,
      scan_duration_ms: report.metadata?.scan_duration_ms
    });
  } catch (error) {
    console.error('Scan error:', error);
    res.status(500).json({
      error: 'Scan failed',
      message: error.message,
      vulnerabilities: [],
      network_scan: [],
      security_score: 0
    });
  }
});

router.post('/attacks', async (req, res) => {
  const { url } = req.body;
  if (!url) return res.status(400).json({ error: 'URL is required' });
  let cleanUrl = url.trim();
  if (!cleanUrl.startsWith('http://') && !cleanUrl.startsWith('https://')) cleanUrl = 'http://' + cleanUrl;
  try {
    const attackResult = await runPythonScript('attack_simulator.py', [cleanUrl]).catch(e => ({ attack_results: [], error: e.message }));
    const attack_results = attackResult.attack_results || [];

    const host = cleanUrl.replace(/^https?:\/\//, '').split('/')[0].toLowerCase();
    const escaped = host.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const docs = await ScanReport.find({
      $or: [
        { url: cleanUrl },
        { url: cleanUrl.replace(/\/$/, '') },
        { url: { $regex: new RegExp('^https?://' + escaped, 'i') } }
      ]
    }).sort({ scan_date: -1 }).limit(1);
    const existing = docs[0] || null;

    if (existing) {
      const vulns = existing.vulnerabilities || [];
      const risk = calculateRisk(vulns, attack_results);
      existing.attack_results = attack_results;
      existing.security_score = risk.security_score ?? existing.security_score;
      existing.risk_level = risk.risk_level ?? existing.risk_level;
      existing.recommendations = risk.recommendations ?? existing.recommendations;
      await existing.save();
    }

    res.json({
      url: cleanUrl,
      attack_results,
      id: existing?._id,
      security_score: existing?.security_score,
      security_score_before_attack: existing?.security_score_before_attack,
      report: existing ? existing.toObject() : null
    });
  } catch (error) {
    res.status(500).json({ error: error.message, attack_results: [] });
  }
});

router.get('/report/:id', async (req, res) => {
  try {
    const report = await ScanReport.findById(req.params.id);
    if (!report) {
      return res.status(404).json({ error: 'Report not found' });
    }
    res.json(report);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

router.get('/reports', async (req, res) => {
  try {
    const reports = await ScanReport.find({}).sort({ scan_date: -1 }).limit(50).lean();
    const enriched = reports.map(r => {
      const vulns = r.vulnerabilities || [];
      const attacks = r.attack_results || [];
      const risk = calculateRisk(vulns, attacks);
      const riskBefore = calculateRisk(vulns, []);
      return {
        ...r,
        security_score_before_attack: r.security_score_before_attack ?? riskBefore.security_score,
        security_score: attacks.length > 0 ? risk.security_score : (r.security_score ?? risk.security_score)
      };
    });
    res.json(enriched);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

export default router;
