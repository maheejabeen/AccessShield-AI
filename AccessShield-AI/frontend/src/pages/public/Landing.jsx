import { Link } from 'react-router-dom';
import {
  Activity, ArrowRight, BadgeCheck, Bell, Building2, Check, FlaskConical, Fingerprint, GraduationCap, HeartPulse,
  KeyRound, Landmark, LayoutDashboard, Lock, MailWarning, Minus, Radar, ScrollText, ShoppingCart, Rocket, Server,
} from 'lucide-react';

const modules = [
  { icon: Lock, title: 'Secure Authentication', text: 'BCrypt hashing, JWT sessions, authenticator-app MFA, strong password policy, lockout and admin-assisted recovery.' },
  { icon: Radar, title: 'Intelligent Threat Detection', text: 'Configurable rules detect brute force, credential stuffing, new devices, odd hours and likely account compromise.' },
  { icon: KeyRound, title: 'Unauthorized Access Prevention', text: 'Role-based access control, rate limiting, privilege-escalation blocking and instant session revocation.' },
  { icon: MailWarning, title: 'Phishing & Credential Protection', text: 'Explainable URL and email analysis, plus breach checks that never send or store the real password.' },
  { icon: ScrollText, title: 'Security Monitoring', text: 'Every login, block and admin action is recorded in a hash-chained, tamper-evident audit log.' },
  { icon: Bell, title: 'Real-Time Alerts', text: 'Severity-ranked alerts with affected users, source IPs and recommended response actions.' },
  { icon: LayoutDashboard, title: 'Administrator Dashboard', text: 'One console for logins, threats, sessions, high-risk accounts and daily, weekly and monthly reports.' },
  { icon: FlaskConical, title: 'Attack Simulation Lab', text: 'Safely replay common attacks against your own deployment and prove the controls work.' },
];

const pipeline = [
  { step: '01', title: 'Capture', text: 'Every authentication and API request passes through AccessShield security filters.' },
  { step: '02', title: 'Analyze', text: 'The detection engine checks the event against rules for patterns, frequency and context.' },
  { step: '03', title: 'Prevent', text: 'Suspicious requests are blocked, accounts locked, or sessions revoked automatically.' },
  { step: '04', title: 'Respond', text: 'Administrators get an alert with severity, evidence and the recommended next step.' },
];

const customers = [
  { icon: Landmark, name: 'Banks & financial services' },
  { icon: HeartPulse, name: 'Hospitals & healthcare' },
  { icon: Server, name: 'IT & software companies' },
  { icon: GraduationCap, name: 'Universities & schools' },
  { icon: ShoppingCart, name: 'E-commerce platforms' },
  { icon: Rocket, name: 'Startups & enterprises' },
  { icon: Building2, name: 'Public sector*' },
];

const compare = [
  ['Verifies username and password', true, true],
  ['Detects brute force & credential stuffing', false, true],
  ['Flags new devices and unusual login times', false, true],
  ['Detects success-after-failures (possible compromise)', false, true],
  ['Blocks employees from admin resources and alerts', 'partial', true],
  ['Revokes stolen or old sessions instantly', false, true],
  ['Blocks SQL injection / XSS payloads at the edge', false, true],
  ['Tamper-evident audit trail for auditors', false, true],
  ['Prove controls with built-in attack simulation', false, true],
];

function Cell({ v }) {
  if (v === true) return <Check className="mx-auto h-5 w-5 text-emerald-400" />;
  if (v === 'partial') return <span className="text-xs text-amber-300">Partial</span>;
  return <Minus className="mx-auto h-5 w-5 text-slate-600" />;
}

function ConsolePreview() {
  const bars = [38, 52, 44, 61, 48, 72, 57, 66, 49, 80, 63, 70];
  return (
    <div className="card relative overflow-hidden p-4 shadow-2xl shadow-brand-500/10">
      <div className="mb-3 flex items-center gap-1.5">
        <span className="h-2.5 w-2.5 rounded-full bg-red-400/70" />
        <span className="h-2.5 w-2.5 rounded-full bg-amber-400/70" />
        <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/70" />
        <span className="ml-3 text-[11px] text-slate-500">AccessShield console — illustrative preview</span>
      </div>
      <div className="grid grid-cols-3 gap-2">
        {[
          ['Blocked attempts', 'bg-red-400/30'],
          ['Active sessions', 'bg-brand-400/30'],
          ['Open alerts', 'bg-amber-300/30'],
        ].map(([l, c]) => (
          <div key={l} className="rounded-lg border border-navy-700 bg-navy-950/60 p-2.5">
            <p className="text-[10px] text-slate-500">{l}</p>
            <div className={`mt-1 h-4 w-10 rounded ${c}`} />
          </div>
        ))}
      </div>
      <div className="mt-3 flex h-28 items-end gap-1.5 rounded-lg border border-navy-700 bg-navy-950/60 p-3">
        {bars.map((h, i) => (
          <div key={i} className="flex-1 rounded-t bg-gradient-to-t from-brand-600/40 to-brand-400/80" style={{ height: `${h}%` }} />
        ))}
      </div>
      <div className="mt-3 space-y-1.5">
        {[
          ['CRITICAL', 'Credential stuffing from 203.0.113.77', 'bg-red-500/20 text-red-300'],
          ['HIGH', 'Brute-force attack on a user account', 'bg-orange-500/20 text-orange-300'],
          ['MEDIUM', 'New device login detected', 'bg-amber-500/20 text-amber-300'],
        ].map(([s, t, c]) => (
          <div key={t} className="flex items-center gap-2 rounded-md border border-navy-700 bg-navy-950/60 px-2.5 py-1.5">
            <span className={`chip ${c}`}>{s}</span>
            <span className="truncate text-xs text-slate-300">{t}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function Landing() {
  return (
    <>
      {/* Hero */}
      <section className="grid-bg relative overflow-hidden border-b border-navy-800">
        <div className="pointer-events-none absolute -top-40 left-1/2 h-[500px] w-[900px] -translate-x-1/2 rounded-full bg-brand-500/15 blur-3xl" />
        <div className="relative mx-auto grid max-w-7xl items-center gap-12 px-5 py-20 lg:grid-cols-2 lg:py-28">
          <div>
            <span className="chip bg-brand-500/10 py-1 text-brand-400 ring-1 ring-brand-500/30">
              <BadgeCheck className="h-3.5 w-3.5" /> Enterprise Cybersecurity Product
            </span>
            <h1 className="mt-5 text-4xl font-extrabold leading-tight tracking-tight text-white sm:text-5xl">
              Intelligent Unauthorized Access <span className="bg-gradient-to-r from-brand-400 to-cyan-300 bg-clip-text text-transparent">Detection & Prevention</span>
            </h1>
            <p className="mt-5 text-lg font-medium text-slate-300">
              Protect Every Access. Detect Every Threat. Secure Every Connection.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Link to="/register" className="btn-primary px-5 py-3">
                Start free trial <ArrowRight className="h-4 w-4" />
              </Link>
              <Link to="/contact" className="btn-secondary px-5 py-3">Book a demo</Link>
            </div>
            <div className="mt-8 flex flex-wrap gap-x-6 gap-y-2 text-sm text-slate-400">
              {['MFA & JWT sessions', 'Rule-based detection engine', 'Tamper-evident audit log'].map((t) => (
                <span key={t} className="flex items-center gap-1.5"><Check className="h-4 w-4 text-emerald-400" />{t}</span>
              ))}
            </div>
          </div>
          <ConsolePreview />
        </div>
      </section>

      {/* Mission */}
      <section className="mx-auto max-w-5xl px-5 py-16 text-center">
        <p className="text-xs font-semibold uppercase tracking-[0.2em] text-brand-400">Our mission</p>
        <p className="mt-4 text-2xl font-semibold leading-relaxed text-white sm:text-3xl">
          Help organizations protect their digital assets by identifying suspicious access, preventing unauthorized activities,
          and responding to cyber threats intelligently.
        </p>
      </section>

      {/* Problem */}
      <section className="border-y border-navy-800 bg-navy-900/40">
        <div className="mx-auto grid max-w-7xl gap-10 px-5 py-16 lg:grid-cols-3">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.2em] text-brand-400">The problem</p>
            <h2 className="mt-3 text-3xl font-bold text-white">A password check is not a security strategy</h2>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 lg:col-span-2">
            {[
              ['Stolen credentials', 'Phished or leaked passwords let attackers sign in as real employees.'],
              ['Brute force & stuffing', 'Automated tools try thousands of passwords and leaked combinations.'],
              ['Session hijacking', 'Stolen tokens keep working unless sessions can be revoked.'],
              ['Insider & API abuse', 'Users and scripts probe resources they should never reach.'],
            ].map(([t, d]) => (
              <div key={t} className="card p-5">
                <Fingerprint className="h-5 w-5 text-red-400" />
                <p className="mt-3 font-semibold text-white">{t}</p>
                <p className="mt-1 text-sm text-slate-400">{d}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Modules */}
      <section className="mx-auto max-w-7xl px-5 py-20">
        <div className="max-w-2xl">
          <p className="text-xs font-semibold uppercase tracking-[0.2em] text-brand-400">Platform</p>
          <h2 className="mt-3 text-3xl font-bold text-white">Eight modules. One security console.</h2>
        </div>
        <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {modules.map(({ icon: Icon, title, text }) => (
            <div key={title} className="card group p-5 transition hover:border-brand-500/40">
              <div className="grid h-10 w-10 place-items-center rounded-lg bg-brand-500/10 text-brand-400 ring-1 ring-brand-500/20">
                <Icon className="h-5 w-5" />
              </div>
              <p className="mt-4 font-semibold text-white">{title}</p>
              <p className="mt-1.5 text-sm leading-relaxed text-slate-400">{text}</p>
            </div>
          ))}
        </div>
      </section>

      {/* How it works */}
      <section className="border-y border-navy-800 bg-navy-900/40">
        <div className="mx-auto max-w-7xl px-5 py-20">
          <h2 className="text-3xl font-bold text-white">How AccessShield works</h2>
          <div className="mt-10 grid gap-4 md:grid-cols-4">
            {pipeline.map((p) => (
              <div key={p.step} className="card relative p-5">
                <span className="font-mono text-sm text-brand-400">{p.step}</span>
                <p className="mt-2 text-lg font-semibold text-white">{p.title}</p>
                <p className="mt-1.5 text-sm text-slate-400">{p.text}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Comparison */}
      <section className="mx-auto max-w-5xl px-5 py-20">
        <h2 className="text-center text-3xl font-bold text-white">Why not rely on basic authentication alone?</h2>
        <div className="card mt-10 overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="table-head">
                <th className="px-5 py-3">Capability</th>
                <th className="px-5 py-3 text-center">Basic login system</th>
                <th className="px-5 py-3 text-center text-brand-400">AccessShield AI</th>
              </tr>
            </thead>
            <tbody>
              {compare.map(([c, a, b]) => (
                <tr key={c} className="table-row">
                  <td className="px-5 py-3 text-slate-300">{c}</td>
                  <td className="px-5 py-3 text-center"><Cell v={a} /></td>
                  <td className="px-5 py-3 text-center"><Cell v={b} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Customers */}
      <section className="border-y border-navy-800 bg-navy-900/40">
        <div className="mx-auto max-w-7xl px-5 py-16">
          <h2 className="text-center text-2xl font-bold text-white">Built for organizations that cannot afford unauthorized access</h2>
          <div className="mt-8 flex flex-wrap justify-center gap-3">
            {customers.map(({ icon: Icon, name }) => (
              <span key={name} className="flex items-center gap-2 rounded-full border border-navy-700 bg-navy-900 px-4 py-2 text-sm text-slate-300">
                <Icon className="h-4 w-4 text-brand-400" /> {name}
              </span>
            ))}
          </div>
          <p className="mt-4 text-center text-xs text-slate-500">*Subject to applicable procurement and compliance requirements.</p>
        </div>
      </section>

      {/* CTA */}
      <section className="mx-auto max-w-7xl px-5 py-20">
        <div className="card relative overflow-hidden p-10 text-center">
          <div className="pointer-events-none absolute inset-0 bg-gradient-to-r from-brand-600/20 via-transparent to-cyan-500/10" />
          <Activity className="mx-auto h-8 w-8 text-brand-400" />
          <h2 className="relative mt-4 text-3xl font-bold text-white">See your access risks clearly</h2>
          <p className="relative mx-auto mt-3 max-w-xl text-slate-400">
            Start a free trial, run the attack simulation lab against your own deployment, and watch AccessShield detect and block each attack.
          </p>
          <div className="relative mt-7 flex justify-center gap-3">
            <Link to="/register" className="btn-primary px-5 py-3">Start free trial</Link>
            <Link to="/pricing" className="btn-secondary px-5 py-3">View plans</Link>
          </div>
        </div>
      </section>
    </>
  );
}
