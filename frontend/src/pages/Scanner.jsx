import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { scanWebsite } from '../api/client';
import LoadingSpinner from '../components/LoadingSpinner';

export default function Scanner() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    if (!url.trim()) {
      setError('Please enter a website URL');
      return;
    }
    setLoading(true);
    try {
      const result = await scanWebsite(url.trim());
      navigate(`/results/${result.id}`, { state: { report: result } });
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Scan failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="max-w-2xl mx-auto">
      <h1 className="text-2xl font-bold text-white mb-2">Website Vulnerability Scanner</h1>
      <p className="text-slate-400 mb-4">Enter a URL to run a vulnerability scan (before attacks). Then go to <strong className="text-cyan-400">4 Attacks</strong> to perform attacks and update the score.</p>

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="block text-sm font-medium text-slate-300 mb-2">Website URL</label>
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com or http://localhost:3000"
            className="w-full px-4 py-3 rounded-lg bg-slate-800 border border-slate-600 text-white placeholder-slate-500 focus:ring-2 focus:ring-cyan-500 focus:border-transparent"
            disabled={loading}
          />
        </div>
        {error && (
          <p className="text-red-400 text-sm">{error}</p>
        )}
        <button
          type="submit"
          disabled={loading}
          className="w-full py-3 bg-cyan-500 hover:bg-cyan-400 disabled:bg-slate-600 text-slate-900 font-semibold rounded-lg transition flex items-center justify-center gap-2"
        >
          {loading ? (
            <span className="flex items-center gap-2">
              <span className="w-5 h-5 border-2 border-slate-900 border-t-cyan-400 rounded-full animate-spin" />
              Scanning...
            </span>
          ) : (
            'Start Security Scan'
          )}
        </button>
      </form>

      <div className="mt-8 p-4 rounded-lg bg-slate-800/50 border border-slate-700/50">
        <p className="text-slate-400 text-sm">
          <strong>Example URLs for testing:</strong> http://localhost:3000, http://localhost:5000, https://example.com
        </p>
      </div>
    </div>
  );
}
