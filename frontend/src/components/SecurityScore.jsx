export default function SecurityScore({ score = 0, riskLevel = 'N/A' }) {
  const getColor = () => {
    if (score >= 80) return 'text-emerald-400';
    if (score >= 60) return 'text-amber-400';
    if (score >= 40) return 'text-orange-400';
    return 'text-red-400';
  };
  const getRing = () => {
    if (score >= 80) return 'ring-emerald-500/50';
    if (score >= 60) return 'ring-amber-500/50';
    if (score >= 40) return 'ring-orange-500/50';
    return 'ring-red-500/50';
  };
  return (
    <div className={`rounded-xl p-6 bg-slate-800/50 border border-slate-700/50 ring-2 ${getRing()}`}>
      <p className="text-slate-400 text-sm uppercase tracking-wider mb-1">Security Score</p>
      <p className={`text-5xl font-bold ${getColor()}`}>{score} <span className="text-2xl text-slate-500">/ 100</span></p>
      <p className="mt-2 text-slate-400">Risk Level: <span className="font-semibold text-white">{riskLevel}</span></p>
    </div>
  );
}
