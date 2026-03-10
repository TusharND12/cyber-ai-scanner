import { Link } from 'react-router-dom';

export default function Home() {
  return (
    <div className="space-y-12">
      <section className="text-center py-12">
        <h1 className="text-4xl font-bold text-white mb-4">
          AI Cybersecurity Vulnerability Scanner
        </h1>
        <p className="text-xl text-slate-400 max-w-2xl mx-auto">
          A professional-grade platform for ethical hacking and penetration testing education.
          Scan websites for vulnerabilities, simulate attacks, and analyze security posture.
        </p>
        <Link
          to="/scanner"
          className="inline-flex items-center gap-2 mt-8 px-6 py-3 bg-cyan-500 hover:bg-cyan-400 text-slate-900 font-semibold rounded-lg transition"
        >
          Start Security Scan →
        </Link>
      </section>

      <section className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
        {[
          { title: 'Vulnerability Scanner', desc: 'SQL Injection, XSS, Security Misconfiguration, Missing Headers, Directory Traversal, Weak Auth', icon: '🔍' },
          { title: 'Attack Simulation', desc: 'Ethical hacking payload tests: SQLi, XSS, Directory Traversal, Brute Force simulation on login forms', icon: '⚔️' },
          { title: 'Network Scanner', desc: 'Nmap-based open port and service detection (HTTP, HTTPS, SSH, etc.)', icon: '🌐' },
          { title: 'Malware Analyzer', desc: 'Suspicious domains, obfuscated scripts, malware indicators', icon: '🦠' },
          { title: 'Risk Score System', desc: 'AI-driven security score: 100 - (High×20 + Medium×10 + Low×5)', icon: '📊' },
          { title: 'Reports', desc: 'Downloadable HTML/PDF reports and recommendations', icon: '📄' },
        ].map((c, i) => (
          <div key={i} className="p-6 rounded-xl bg-slate-800/50 border border-slate-700/50 hover:border-cyan-500/30 transition">
            <span className="text-3xl mb-4 block">{c.icon}</span>
            <h3 className="text-lg font-semibold text-white mb-2">{c.title}</h3>
            <p className="text-slate-400 text-sm">{c.desc}</p>
          </div>
        ))}
      </section>

      <section className="p-6 rounded-xl bg-amber-500/10 border border-amber-500/30">
        <p className="text-amber-200 text-sm">
          ⚠️ <strong>Educational use only.</strong> This system is designed for ethical hacking and penetration testing in controlled environments.
          Only scan websites you own or have explicit permission to test.
        </p>
      </section>
    </div>
  );
}
