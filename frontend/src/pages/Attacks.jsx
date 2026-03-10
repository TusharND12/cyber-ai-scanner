import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { runAttacks } from '../api/client';

const ATTACK_INFO = {
  'SQL Injection': {
    description: 'Injects malicious SQL into application inputs to manipulate database queries.',
    howItWorks: [
      '1. Identify input points (URL params, form fields) that interact with a database.',
      '2. Inject payloads like \' OR \'1\'=\'1 to break out of SQL string and force true condition.',
      '3. Check server response for database error messages (MySQL, PostgreSQL, etc.).',
      '4. If errors are reflected, the app concatenates user input into SQL (vulnerable).'
    ],
    payloadExample: '\' OR \'1\'=\'1',
    mitigation: 'Use parameterized queries / prepared statements. Never concatenate user input into SQL.',
  },
  'XSS': {
    description: 'Injects malicious scripts into web pages viewed by other users.',
    howItWorks: [
      '1. Inject HTML/JavaScript payloads (<script>, onerror=) into URL or form inputs.',
      '2. If the app echoes input back without encoding (reflected XSS), script executes.',
      '3. Check if payload appears unchanged in the HTML response.',
      '4. Unescaped reflection = vulnerable. Attacker can steal cookies, redirect users.'
    ],
    payloadExample: '<script>alert("XSS")</script>',
    mitigation: 'Encode output (HTML entities). Use Content-Security-Policy. Sanitize input.',
  },
  'Directory Traversal': {
    description: 'Exploits file path validation to read files outside web root.',
    howItWorks: [
      '1. Find parameters that load files (e.g., ?file=report.pdf).',
      '2. Use ../ to escape directory (e.g., ../../etc/passwd).',
      '3. Server may return sensitive system files if path not validated.',
      '4. Detection: look for /etc/passwd content, root: entries in response.'
    ],
    payloadExample: '../../etc/passwd',
    mitigation: 'Validate file paths. Use allowlists. Never use user input directly in path.',
  },
  'Brute Force Simulation': {
    description: 'Attempts to guess credentials by trying many username/password combinations.',
    howItWorks: [
      '1. Identify login endpoints (e.g., /login, /admin).',
      '2. Brute force would try common creds: admin:admin, root:root, etc.',
      '3. We only simulate: detect login forms; no actual credential guessing.',
      '4. Real brute force needs rate limiting, CAPTCHA, account lockout to mitigate.'
    ],
    payloadExample: 'N/A (form detection only)',
    mitigation: 'Rate limiting, CAPTCHA, lockout, MFA, strong password policy.',
  },
};

export default function Attacks() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [results, setResults] = useState(null);
  const [expanded, setExpanded] = useState({});
  const navigate = useNavigate();

  const handleRun = async (e) => {
    e.preventDefault();
    setError('');
    setResults(null);
    if (!url.trim()) {
      setError('Please enter a URL');
      return;
    }
    setLoading(true);
    try {
      const data = await runAttacks(url.trim());
      setResults(data);
      setExpanded(Object.fromEntries(ATTACK_NAMES.map(n => [n, true])));
      if (data.id && data.report) {
        window.dispatchEvent(new CustomEvent('report-updated', { detail: data }));
      }
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Attack run failed');
    } finally {
      setLoading(false);
    }
  };

  const toggle = (name) => setExpanded(p => ({ ...p, [name]: !p[name] }));

  const ATTACK_NAMES = ['SQL Injection', 'XSS', 'Directory Traversal', 'Brute Force Simulation'];
  const attacks = results?.attack_results || [];
  const grouped = {};
  for (const name of ATTACK_NAMES) {
    grouped[name] = attacks.filter(a => a.attackType === name);
  }

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-white">Perform 4 Attacks</h1>
        <p className="text-slate-400 mt-1">Scan a URL on the <strong className="text-cyan-400">Scanner</strong> first to get the &quot;before&quot; score. Then run attacks here—the report will update and the score will change on the Dashboard.</p>
      </div>

      <form onSubmit={handleRun} className="flex gap-4">
        <input
          type="text"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://example.com or http://localhost:3000"
          className="flex-1 px-4 py-3 rounded-lg bg-slate-800 border border-slate-600 text-white placeholder-slate-500 focus:ring-2 focus:ring-cyan-500"
          disabled={loading}
        />
        <button
          type="submit"
          disabled={loading}
          className="px-6 py-3 bg-red-500/80 hover:bg-red-500 disabled:opacity-50 text-white font-semibold rounded-lg transition"
        >
          {loading ? 'Running...' : 'Run 4 Attacks'}
        </button>
      </form>

      {error && <p className="text-red-400">{error}</p>}

      {results && (
        <div className="space-y-6">
          {results.id && results.report && (
            <div className="p-4 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-between">
              <span className="text-emerald-400">
                Report updated. Score: Before <strong>{results.security_score_before_attack ?? '-'}</strong> → After <strong>{results.security_score ?? '-'}</strong>
              </span>
              <button
                onClick={() => navigate(`/results/${results.id}`)}
                className="px-3 py-1.5 bg-emerald-500/20 text-emerald-400 rounded hover:bg-emerald-500/30 text-sm"
              >
                View Report
              </button>
            </div>
          )}
          {results.id && !results.report && (
            <p className="text-amber-400 text-sm">Run a scan on the Scanner page first for this URL to update the report and Dashboard.</p>
          )}
          <p className="text-cyan-400 font-mono text-sm">Target: {results.url}</p>

          {ATTACK_NAMES.map((name, idx) => {
            const items = grouped[name] || [];
            const last = items[items.length - 1];
            const success = last?.success ?? false;
            const info = ATTACK_INFO[name];
            const isOpen = expanded[name] ?? true;

            return (
              <div
                key={name}
                className="rounded-xl overflow-hidden bg-slate-800/50 border border-slate-700/50"
              >
                <button
                  onClick={() => toggle(name)}
                  className="w-full flex items-center justify-between px-5 py-4 text-left hover:bg-slate-800/80 transition"
                >
                  <div className="flex items-center gap-3">
                    <span className="text-lg font-semibold text-white">Attack {idx + 1}: {name}</span>
                    <span className={`px-2 py-1 rounded text-xs font-medium ${success ? 'bg-red-500/20 text-red-400' : 'bg-emerald-500/20 text-emerald-400'}`}>
                      {success ? 'Vulnerable' : 'Not vulnerable'}
                    </span>
                    {last?.cwe && <span className="text-xs text-slate-500">{last.cwe}</span>}
                  </div>
                  <span className="text-slate-400">{isOpen ? '▼' : '▶'}</span>
                </button>

                {isOpen && (
                  <div className="px-5 pb-5 space-y-4 border-t border-slate-700/50 pt-4">
                    <div className="text-slate-400 text-sm">
                      <p className="mb-2">{info?.description}</p>
                      <div className="bg-slate-900/60 rounded-lg p-3 font-mono text-xs">
                        <p className="text-slate-500 mb-2 font-semibold">How this attack is performed:</p>
                        {info?.howItWorks.map((step, i) => (
                          <p key={i} className="mb-1">{step}</p>
                        ))}
                      </div>
                    </div>

                    {last && (
                      <>
                        <div className="grid gap-2 text-sm">
                          <div><span className="text-slate-500">Injection point:</span> <code className="text-cyan-400">{last.injectionPoint || 'N/A'}</code></div>
                          <div><span className="text-slate-500">HTTP Status:</span> <span className="text-slate-300">{last.httpStatus || 'N/A'}</span></div>
                          <div><span className="text-slate-500">Payload used:</span> <code className="text-amber-400 break-all">{last.payload}</code></div>
                          <div><span className="text-slate-500">Payloads tested:</span> <span className="text-slate-300">{Array.isArray(last.payloadsTested) ? last.payloadsTested.join(', ') : last.payloadsTested}</span></div>
                        </div>
                        <div className="text-sm">
                          <p className="text-slate-500 mb-1">Methodology applied:</p>
                          <p className="text-slate-300 bg-slate-900/40 rounded p-3">{last.methodology}</p>
                        </div>
                        <div className="text-sm">
                          <p className="text-slate-500 mb-1">Server response:</p>
                          <pre className="text-slate-400 bg-slate-900/60 rounded p-3 overflow-x-auto text-xs whitespace-pre-wrap break-words">{last.response}</pre>
                          {last.responsePreview && last.responsePreview !== last.response && (
                            <p className="text-slate-500 mt-1 text-xs">Preview: {last.responsePreview}</p>
                          )}
                        </div>
                        {info?.mitigation && (
                          <div className="text-sm p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30">
                            <p className="text-emerald-400 font-medium">Mitigation:</p>
                            <p className="text-slate-300">{info.mitigation}</p>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}
              </div>
            );
          })}

          <div className="rounded-lg border border-slate-700/50 overflow-hidden">
            <h3 className="px-4 py-3 bg-slate-800/80 text-white font-semibold">Summary</h3>
            <table className="w-full text-left">
              <thead>
                <tr className="bg-slate-800/50">
                  <th className="px-4 py-3 text-slate-300 font-medium">#</th>
                  <th className="px-4 py-3 text-slate-300 font-medium">Attack Type</th>
                  <th className="px-4 py-3 text-slate-300 font-medium">Result</th>
                  <th className="px-4 py-3 text-slate-300 font-medium">Payload</th>
                </tr>
              </thead>
              <tbody>
                {attacks.map((a, i) => (
                  <tr key={i} className="border-t border-slate-700/50">
                    <td className="px-4 py-3 text-slate-500">{i + 1}</td>
                    <td className="px-4 py-3 font-mono text-cyan-400">{a.attackType}</td>
                    <td className="px-4 py-3">
                      <span className={a.success ? 'text-red-400' : 'text-emerald-400'}>
                        {a.success ? 'Vulnerable' : 'Blocked'}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-slate-400 text-sm max-w-xs truncate">{a.payload}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
