export default function LoadingSpinner({ text = 'Scanning...' }) {
  return (
    <div className="flex flex-col items-center justify-center py-16">
      <div className="relative w-24 h-24">
        <div className="absolute inset-0 border-4 border-cyan-500/30 rounded-full" />
        <div className="absolute inset-0 border-4 border-transparent border-t-cyan-400 rounded-full animate-spin" />
        <div className="absolute inset-2 border-4 border-transparent border-b-cyan-300 rounded-full animate-spin" style={{ animationDirection: 'reverse', animationDuration: '1.5s' }} />
      </div>
      <p className="mt-4 text-cyan-400 font-medium">{text}</p>
      <p className="text-sm text-slate-500 mt-1">Analyzing vulnerabilities, network, and attack surface...</p>
    </div>
  );
}
