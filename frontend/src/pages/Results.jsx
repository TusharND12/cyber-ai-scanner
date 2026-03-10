import { useState, useEffect } from 'react';
import { useParams, useLocation } from 'react-router-dom';
import { getReport } from '../api/client';
import VulnerabilityTable from '../components/VulnerabilityTable';
import SecurityScore from '../components/SecurityScore';
import LoadingSpinner from '../components/LoadingSpinner';
import { Chart as ChartJS, ArcElement, Tooltip, Legend } from 'chart.js';
import { Pie } from 'react-chartjs-2';

ChartJS.register(ArcElement, Tooltip, Legend);

export default function Results() {
  const { id } = useParams();
  const location = useLocation();
  const [report, setReport] = useState(location.state?.report || null);
  const [loading, setLoading] = useState(!report && !!id);

  useEffect(() => {
    if (id && !report) {
      getReport(id).then(setReport).catch(console.error).finally(() => setLoading(false));
    }
  }, [id, report]);

  if (loading) return <LoadingSpinner text="Loading report..." />;
  if (!report && !location.state?.report) {
    return (
      <div className="text-center py-16">
        <p className="text-slate-400">No scan results. Run a scan from the Scanner page.</p>
        <a href="/scanner" className="text-cyan-400 hover:underline mt-2 inline-block">Go to Scanner →</a>
      </div>
    );
  }

  const vulns = report.vulnerabilities || [];
  const high = vulns.filter(v => v.severity === 'High').length;
  const medium = vulns.filter(v => v.severity === 'Medium').length;
  const low = vulns.filter(v => v.severity === 'Low').length;

  const pieData = {
    labels: ['High', 'Medium', 'Low'],
    datasets: [{
      data: [high, medium, low],
      backgroundColor: ['#ef4444', '#f59e0b', '#eab308'],
      borderColor: ['#dc2626', '#d97706', '#ca8a04'],
      borderWidth: 1,
    }],
  };

  const openReportPdf = () => {
    const reportId = report._id || report.id;
    if (reportId) window.open(`/api/report/${reportId}/pdf`, '_blank');
  };

  return (
    <div className="space-y-8">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Scan Results</h1>
          <p className="text-cyan-400 font-mono text-sm mt-1">{report.url}</p>
        </div>
        {(report._id || report.id) && (
          <button
            onClick={openReportPdf}
            className="px-4 py-2 bg-slate-700 hover:bg-slate-600 text-white rounded-lg text-sm"
          >
            📄 Download Report
          </button>
        )}
      </div>

      <div className="grid md:grid-cols-3 gap-6">
        {report.security_score_before_attack != null && (
          <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50">
            <p className="text-slate-400 text-sm uppercase tracking-wider mb-1">Before Attack</p>
            <p className="text-4xl font-bold text-slate-300">{report.security_score_before_attack} <span className="text-xl text-slate-500">/ 100</span></p>
            <p className="mt-1 text-slate-500 text-sm">{report.risk_level_before_attack || 'N/A'}</p>
          </div>
        )}
        <SecurityScore score={report.security_score} riskLevel={report.risk_level} />
        <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50">
          <h3 className="text-lg font-semibold text-white mb-4">Vulnerability Distribution</h3>
          <div className="h-48">
            <Pie data={pieData} options={{ maintainAspectRatio: false, plugins: { legend: { labels: { color: '#94a3b8' } } } }} />
          </div>
        </div>
      </div>

      <section>
        <h2 className="text-xl font-semibold text-white mb-4">Detected Vulnerabilities</h2>
        <VulnerabilityTable vulnerabilities={vulns} />
      </section>

      {report.attack_results?.length > 0 && (
        <section>
          <h2 className="text-xl font-semibold text-white mb-4">Attack Simulation Results</h2>
          <div className="overflow-x-auto rounded-lg border border-slate-700/50">
            <table className="w-full text-left">
              <thead>
                <tr className="bg-slate-800/80">
                  <th className="px-4 py-3 text-slate-300 font-medium">Attack Type</th>
                  <th className="px-4 py-3 text-slate-300 font-medium">Success</th>
                  <th className="px-4 py-3 text-slate-300 font-medium">Payload</th>
                  <th className="px-4 py-3 text-slate-300 font-medium">Response</th>
                </tr>
              </thead>
              <tbody>
                {report.attack_results.map((a, i) => (
                  <tr key={i} className="border-t border-slate-700/50">
                    <td className="px-4 py-3 font-mono text-sm">{a.attackType}</td>
                    <td className="px-4 py-3">
                      <span className={a.success ? 'text-red-400' : 'text-emerald-400'}>
                        {a.success ? 'Yes' : 'No'}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-slate-400 text-sm max-w-xs truncate">{a.payload}</td>
                    <td className="px-4 py-3 text-slate-400 text-sm max-w-md truncate">{a.response}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {report.ssl_tls && (
        <section>
          <h2 className="text-xl font-semibold text-white mb-4">🔒 SSL/TLS</h2>
          <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50 space-y-4">
            {report.ssl_tls.message && <p className="text-slate-400">{report.ssl_tls.message}</p>}
            {report.ssl_tls.cert_info && !report.ssl_tls.cert_info.error && (
              <div className="text-sm text-slate-400">
                <p>Issuer: {report.ssl_tls.cert_info.issuer?.O || 'N/A'}</p>
                {report.ssl_tls.cert_info.expires && <p>Expires: {report.ssl_tls.cert_info.expires} ({report.ssl_tls.cert_info.days_until_expiry} days)</p>}
              </div>
            )}
            {(report.ssl_tls.results || []).length > 0 && (
              <ul className="space-y-2">
                {report.ssl_tls.results.map((r, i) => (
                  <li key={i} className={`p-3 rounded-lg ${r.severity === 'High' ? 'bg-red-500/10' : r.severity === 'Medium' ? 'bg-amber-500/10' : 'bg-slate-700/30'}`}>
                    <span className="font-medium text-white">{r.type}</span>: {r.description}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      )}

      {report.http_methods && (report.http_methods.dangerous_detected?.length > 0 || report.http_methods.findings?.length > 0) && (
        <section>
          <h2 className="text-xl font-semibold text-white mb-4">🌐 HTTP Methods</h2>
          <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50">
            <p className="text-slate-400 mb-2">Allowed: {report.http_methods.allowed?.join(', ') || 'N/A'}</p>
            {report.http_methods.dangerous_detected?.length > 0 && (
              <p className="text-amber-400 mb-2">Dangerous: {report.http_methods.dangerous_detected.join(', ')}</p>
            )}
            {report.http_methods.findings?.map((f, i) => (
              <p key={i} className="text-slate-300 text-sm mt-2">• {f.description}</p>
            ))}
          </div>
        </section>
      )}

      {report.auth_findings?.length > 0 && (
        <section>
          <h2 className="text-xl font-semibold text-white mb-4">🔐 Authentication</h2>
          <ul className="space-y-2">
            {report.auth_findings.map((f, i) => (
              <li key={i} className="p-3 rounded-lg bg-slate-800/50 border border-slate-700/50">
                <span className={`px-2 py-0.5 rounded text-xs ${f.severity === 'High' ? 'sev-high' : f.severity === 'Medium' ? 'sev-medium' : 'sev-low'}`}>{f.severity}</span>
                <span className="ml-2 text-white">{f.type}</span>: {f.description}
              </li>
            ))}
          </ul>
        </section>
      )}

      {report.subdomains?.list?.length > 0 && (
        <section>
          <h2 className="text-xl font-semibold text-white mb-4">🔍 Subdomain Discovery</h2>
          <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50">
            <p className="text-slate-400 mb-2">Base: {report.subdomains.base_domain}</p>
            <p className="text-cyan-400 mb-4">{report.subdomains.count} subdomains found</p>
            <div className="flex flex-wrap gap-2">
              {report.subdomains.list.map((s, i) => (
                <span key={i} className="px-3 py-1 rounded bg-slate-700/50 font-mono text-sm text-slate-300">{s}</span>
              ))}
            </div>
          </div>
        </section>
      )}

      {report.password_policy?.findings?.length > 0 && (
        <section>
          <h2 className="text-xl font-semibold text-white mb-4">🔑 Password Policy</h2>
          <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50">
            {report.password_policy.policy?.indications?.length > 0 && (
              <p className="text-slate-400 mb-4">Indications: {report.password_policy.policy.indications.join(', ')}</p>
            )}
            <ul className="space-y-2">
              {report.password_policy.findings.map((f, i) => (
                <li key={i} className="text-slate-300">• {f.description}</li>
              ))}
            </ul>
          </div>
        </section>
      )}

      {report.compliance && Object.keys(report.compliance).length > 0 && (
        <section>
          <h2 className="text-xl font-semibold text-white mb-4">📋 Compliance</h2>
          <div className="grid md:grid-cols-2 gap-4">
            {Object.entries(report.compliance).map(([framework, data]) => (
              <div key={framework} className="rounded-xl p-4 bg-slate-800/50 border border-slate-700/50">
                <div className="flex items-center justify-between mb-2">
                  <span className="font-semibold text-white">{framework}</span>
                  <span className={`px-2 py-1 rounded text-xs ${data.status === 'Compliant' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-red-500/20 text-red-400'}`}>
                    {data.status}
                  </span>
                </div>
                <p className="text-slate-500 text-xs mb-2">{data.name}</p>
                {data.impacted?.length > 0 && (
                  <ul className="text-sm text-slate-400">
                    {data.impacted.map((c, i) => (
                      <li key={i}>• {c.control}: {c.title}</li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {report.network_scan?.length > 0 && (
        <section>
          <h2 className="text-xl font-semibold text-white mb-4">Network Scan</h2>
          <div className="overflow-x-auto rounded-lg border border-slate-700/50">
            <table className="w-full text-left">
              <thead>
                <tr className="bg-slate-800/80">
                  <th className="px-4 py-3 text-slate-300 font-medium">Port</th>
                  <th className="px-4 py-3 text-slate-300 font-medium">Protocol</th>
                  <th className="px-4 py-3 text-slate-300 font-medium">Service</th>
                  <th className="px-4 py-3 text-slate-300 font-medium">State</th>
                </tr>
              </thead>
              <tbody>
                {report.network_scan.map((n, i) => (
                  <tr key={i} className="border-t border-slate-700/50">
                    <td className="px-4 py-3 font-mono">{n.port}</td>
                    <td className="px-4 py-3 text-slate-400">{n.protocol}</td>
                    <td className="px-4 py-3 text-slate-400">{n.service}</td>
                    <td className="px-4 py-3 text-emerald-400">{n.state}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {report.recommendations?.length > 0 && (
        <section>
          <h2 className="text-xl font-semibold text-white mb-4">Recommendations</h2>
          <ul className="space-y-2">
            {report.recommendations.map((r, i) => (
              <li key={i} className="flex gap-2 text-slate-300">
                <span className="text-cyan-400">•</span>
                <span>{r}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
