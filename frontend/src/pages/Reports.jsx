import { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { getReports } from '../api/client';

export default function Reports() {
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getReports().then(setReports).catch(console.error).finally(() => setLoading(false));
  }, []);

  const openPdf = (id) => {
    window.open(`/api/report/${id}/pdf`, '_blank');
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center py-24">
        <div className="animate-spin w-12 h-12 border-4 border-cyan-500 border-t-transparent rounded-full" />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <h1 className="text-2xl font-bold text-white">Security Reports</h1>
      <p className="text-slate-400">View and download generated security reports.</p>

      <div className="rounded-lg border border-slate-700/50 overflow-hidden">
        {reports.length === 0 ? (
          <div className="p-12 text-center">
            <p className="text-slate-400 mb-4">No reports yet. Run a scan to generate a report.</p>
            <Link to="/scanner" className="text-cyan-400 hover:underline">Go to Scanner →</Link>
          </div>
        ) : (
          <table className="w-full text-left">
            <thead>
              <tr className="bg-slate-800/80">
                <th className="px-4 py-3 text-slate-300 font-medium">URL</th>
                <th className="px-4 py-3 text-slate-300 font-medium">Score</th>
                <th className="px-4 py-3 text-slate-300 font-medium">Risk Level</th>
                <th className="px-4 py-3 text-slate-300 font-medium">Scan Date</th>
                <th className="px-4 py-3 text-slate-300 font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              {reports.map(r => (
                <tr key={r._id} className="border-t border-slate-700/50 hover:bg-slate-800/30">
                  <td className="px-4 py-3 font-mono text-sm text-cyan-400 max-w-xs truncate">{r.url}</td>
                  <td className="px-4 py-3">{r.security_score}/100</td>
                  <td className="px-4 py-3">
                    <span className={`px-2 py-1 rounded text-xs ${
                      r.risk_level === 'Critical' ? 'sev-high' :
                      r.risk_level === 'High' ? 'sev-high' :
                      r.risk_level === 'Medium' ? 'sev-medium' : 'sev-low'
                    }`}>
                      {r.risk_level}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-slate-400">{new Date(r.scan_date).toLocaleString()}</td>
                  <td className="px-4 py-3 flex gap-2">
                    <Link to={`/results/${r._id}`} className="text-cyan-400 hover:underline">View</Link>
                    <button onClick={() => openPdf(r._id)} className="text-cyan-400 hover:underline">Download</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
