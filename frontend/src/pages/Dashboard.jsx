import { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { getReports } from '../api/client';
import SecurityScore from '../components/SecurityScore';
import { Chart as ChartJS, ArcElement, BarElement, CategoryScale, LinearScale, Tooltip, Legend } from 'chart.js';
import { Pie, Bar } from 'react-chartjs-2';

ChartJS.register(ArcElement, BarElement, CategoryScale, LinearScale, Tooltip, Legend);

export default function Dashboard() {
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const load = () => getReports().then(setReports).catch(console.error).finally(() => setLoading(false));
    load();
    const onUpdate = () => load();
    window.addEventListener('report-updated', onUpdate);
    return () => window.removeEventListener('report-updated', onUpdate);
  }, []);

  const allVulns = reports.flatMap(r => r.vulnerabilities || []);
  const high = allVulns.filter(v => v.severity === 'High').length;
  const medium = allVulns.filter(v => v.severity === 'Medium').length;
  const low = allVulns.filter(v => v.severity === 'Low').length;
  const latest = reports[0];
  const scoreBefore = latest ? (latest.security_score_before_attack ?? latest.security_score ?? 0) : 0;
  const scoreAfter = latest ? (latest.security_score ?? 0) : 0;

  const pieData = {
    labels: ['High', 'Medium', 'Low'],
    datasets: [{ data: [high, medium, low], backgroundColor: ['#ef4444', '#f59e0b', '#eab308'] }],
  };

  const getHost = (u) => { try { return new URL(u).hostname; } catch { return u?.slice?.(0, 30) || 'unknown'; } };
  const recent = reports.slice(0, 8);
  const barData = {
    labels: recent.map(r => getHost(r.url)),
    datasets: [
      {
        label: 'Before Attack',
        data: recent.map(r => r.security_score_before_attack ?? r.security_score ?? 0),
        backgroundColor: 'rgba(100, 116, 139, 0.6)',
      },
      {
        label: 'After Attack',
        data: recent.map(r => r.security_score || 0),
        backgroundColor: 'rgba(6, 182, 212, 0.6)',
      },
    ],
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
      <h1 className="text-2xl font-bold text-white">Security Dashboard</h1>

      <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-6">
        <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50 ring-2 ring-slate-500/30">
          <p className="text-slate-400 text-sm uppercase tracking-wider mb-1">Score Before Attack</p>
          <p className="text-4xl font-bold text-slate-300">{scoreBefore} <span className="text-xl text-slate-500">/ 100</span></p>
          <p className="mt-2 text-slate-500 text-sm">From scan — does not change</p>
        </div>
        <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50 ring-2 ring-cyan-500/30">
          <p className="text-cyan-400 text-sm uppercase tracking-wider mb-1">Score After Attack</p>
          <p className="text-4xl font-bold text-cyan-400">{scoreAfter} <span className="text-xl text-slate-500">/ 100</span></p>
          <p className="mt-2 text-slate-500 text-sm">Updates when you run 4 Attacks</p>
        </div>
        <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50">
          <p className="text-slate-400 text-sm">Total Scans</p>
          <p className="text-3xl font-bold text-white">{reports.length}</p>
        </div>
        <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50">
          <p className="text-slate-400 text-sm">Total Vulnerabilities</p>
          <p className="text-3xl font-bold text-white">{allVulns.length}</p>
        </div>
      </div>

      {latest && latest.security_score_before_attack != null && (
        <div className="rounded-xl p-4 bg-slate-800/30 border border-slate-700/50 flex items-center gap-6">
          <span className="text-slate-400">Latest scan ({latest.url?.replace(/^https?:\/\//, '').slice(0, 40)}):</span>
          <span className="text-slate-300">Before <strong className="text-slate-400">{latest.security_score_before_attack ?? latest.security_score}</strong> → After <strong className="text-cyan-400">{latest.security_score}</strong></span>
          {latest.security_score_before_attack != null && latest.security_score < (latest.security_score_before_attack ?? 0) && (
            <span className="text-amber-400 text-sm">Score dropped after attack simulation</span>
          )}
        </div>
      )}

      <div className="grid md:grid-cols-2 gap-6">
        <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50">
          <h3 className="text-lg font-semibold text-white mb-4">Vulnerability Severity</h3>
          <div className="h-64">
            <Pie data={pieData} options={{ maintainAspectRatio: false, plugins: { legend: { labels: { color: '#94a3b8' } } } }} />
          </div>
        </div>
        <div className="rounded-xl p-6 bg-slate-800/50 border border-slate-700/50">
          <h3 className="text-lg font-semibold text-white mb-4">Before vs After Attack</h3>
          <div className="h-64">
            <Bar data={barData} options={{ maintainAspectRatio: false, scales: { y: { max: 100 }, x: { ticks: { color: '#94a3b8' } } }, plugins: { legend: { labels: { color: '#94a3b8' } } } }} />
          </div>
        </div>
      </div>

      <div>
        <h3 className="text-lg font-semibold text-white mb-4">Recent Scans</h3>
        <div className="rounded-lg border border-slate-700/50 overflow-hidden">
          {reports.length === 0 ? (
            <p className="p-8 text-slate-400 text-center">No scans yet. <Link to="/scanner" className="text-cyan-400 hover:underline">Run a scan</Link></p>
          ) : (
            <table className="w-full">
              <thead>
                <tr className="bg-slate-800/80">
                  <th className="px-4 py-3 text-left text-slate-300 font-medium">URL</th>
                  <th className="px-4 py-3 text-left text-slate-300 font-medium">Before</th>
                  <th className="px-4 py-3 text-left text-slate-300 font-medium">After</th>
                  <th className="px-4 py-3 text-left text-slate-300 font-medium">Date</th>
                  <th className="px-4 py-3 text-left text-slate-300 font-medium">Action</th>
                </tr>
              </thead>
              <tbody>
                {reports.slice(0, 10).map(r => (
                  <tr key={r._id} className="border-t border-slate-700/50">
                    <td className="px-4 py-3 font-mono text-sm text-cyan-400">{r.url}</td>
                    <td className="px-4 py-3 text-slate-400">{(r.security_score_before_attack ?? r.security_score) ?? '-'}/100</td>
                    <td className="px-4 py-3 text-cyan-400">{r.security_score ?? '-'}/100</td>
                    <td className="px-4 py-3 text-slate-400">{new Date(r.scan_date).toLocaleString()}</td>
                    <td className="px-4 py-3">
                      <Link to={`/results/${r._id}`} className="text-cyan-400 hover:underline">View</Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
