import { Compass, Eye, Layers, ShieldCheck } from 'lucide-react';

const roadmap = [
  ['Now', 'Rule-based detection, MFA, RBAC, rate limiting, phishing analysis, audit chain, simulation lab'],
  ['Next', 'Machine-learning anomaly scoring on the same event stream, behavioral baselines per user'],
  ['Later', 'Zero Trust policies, SIEM connectors, threat-intelligence feeds, automated incident response playbooks'],
  ['Future', 'Multi-organization isolation, cloud identity (IAM / SSO) integrations, advanced API security'],
];

const values = [
  { icon: ShieldCheck, title: 'Security by design', text: 'Secure defaults: hashed passwords, short-lived tokens, least privilege, no secrets in code.' },
  { icon: Eye, title: 'Explainable alerts', text: 'Every alert says what happened, who is affected, and what to do. No black boxes.' },
  { icon: Layers, title: 'Modular architecture', text: 'Separate frontend, API, security filters, detection engine and database, ready to scale.' },
  { icon: Compass, title: 'Honest claims', text: 'We publish what the product does today and what is on the roadmap, clearly separated.' },
];

export default function About() {
  return (
    <div className="mx-auto max-w-6xl px-5 py-16">
      <p className="text-xs font-semibold uppercase tracking-[0.2em] text-brand-400">About AccessShield</p>
      <h1 className="mt-3 max-w-3xl text-4xl font-bold text-white">We make it hard to misuse a valid login.</h1>
      <p className="mt-5 max-w-3xl text-slate-400">
        Most breaches start with access: a phished password, a reused credential, a stolen session, or a user reaching data they should not.
        AccessShield AI sits between your users and your resources, verifies that each access looks legitimate, blocks what does not,
        and gives security teams a single clear view of what is happening.
      </p>
      <div className="mt-12 grid gap-4 sm:grid-cols-2">
        {values.map(({ icon: Icon, title, text }) => (
          <div key={title} className="card p-5">
            <Icon className="h-5 w-5 text-brand-400" />
            <p className="mt-3 font-semibold text-white">{title}</p>
            <p className="mt-1 text-sm text-slate-400">{text}</p>
          </div>
        ))}
      </div>
      <h2 className="mt-16 text-2xl font-bold text-white">Five-year product roadmap</h2>
      <ol className="mt-6 space-y-3">
        {roadmap.map(([when, what]) => (
          <li key={when} className="card flex gap-4 p-4">
            <span className="w-16 shrink-0 font-mono text-sm font-semibold text-brand-400">{when}</span>
            <span className="text-sm text-slate-300">{what}</span>
          </li>
        ))}
      </ol>
      <div className="card mt-12 p-6">
        <h2 className="text-lg font-semibold text-white">Technology</h2>
        <p className="mt-2 text-sm text-slate-400">
          React + Vite + Tailwind CSS + Chart.js frontend · Java 21 + Spring Boot + Spring Security + Spring Data JPA backend ·
          JWT sessions with server-side revocation · BCrypt hashing · AES-GCM encryption for MFA secrets · MySQL database.
        </p>
      </div>
    </div>
  );
}
