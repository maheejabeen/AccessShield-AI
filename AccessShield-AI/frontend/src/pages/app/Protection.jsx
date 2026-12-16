import { useState } from 'react';
import { Globe, KeyRound, Mail, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import { post } from '../../api/client';
import { Card, Field, Notice } from '../../components/ui';
import { checkPasswordBreach } from '../../utils/breach';

const VERDICT = {
  LOW_RISK: ['Low risk', 'text-emerald-300', 'bg-emerald-500', ShieldCheck],
  SUSPICIOUS: ['Suspicious', 'text-amber-300', 'bg-amber-500', ShieldQuestion],
  LIKELY_PHISHING: ['Likely phishing', 'text-red-300', 'bg-red-500', ShieldAlert],
};

function ResultView({ r }) {
  const [label, text, bar, Icon] = VERDICT[r.verdict];
  return (
    <div className="mt-4 space-y-4 rounded-lg border border-navy-700 bg-navy-950/60 p-4">
      <div className="flex items-center gap-3">
        <Icon className={`h-8 w-8 ${text}`} />
        <div className="flex-1">
          <p className={`text-lg font-bold ${text}`}>{label}</p>
          <div className="mt-1 h-2 overflow-hidden rounded-full bg-navy-700">
            <div className={`h-full ${bar}`} style={{ width: `${r.score}%` }} />
          </div>
        </div>
        <span className="text-2xl font-bold tabular-nums text-white">{r.score}<span className="text-sm text-slate-500">/100</span></span>
      </div>
      {r.indicators.length > 0 && (
        <div>
          <p className="label">Indicators found</p>
          <ul className="space-y-2">
            {r.indicators.map((i, n) => (
              <li key={n} className="flex gap-3 text-sm">
                <span className="w-9 shrink-0 text-right font-mono text-xs text-orange-300">+{i.weight}</span>
                <span><span className="font-medium text-slate-200">{i.name}.</span> <span className="text-slate-400">{i.explanation}</span></span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <div>
        <p className="label">What to do</p>
        <ul className="list-inside list-disc space-y-1 text-sm text-slate-300">{r.advice.map((a) => <li key={a}>{a}</li>)}</ul>
      </div>
      <p className="text-xs text-slate-500">Heuristic analysis. A low score does not guarantee a link or email is safe.</p>
    </div>
  );
}

function UrlAnalyzer() {
  const [url, setUrl] = useState('');
  const [r, setR] = useState(null);
  const [err, setErr] = useState(null);
  const go = async (e) => {
    e.preventDefault();
    setErr(null);
    try { setR(await post('/api/phishing/analyze-url', { url })); } catch (x) { setErr(x.message); }
  };
  return (
    <Card title="URL analyzer" subtitle="Paste a link before you click it">
      <form onSubmit={go} className="flex gap-2">
        <div className="relative flex-1">
          <Globe className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-slate-500" />
          <input className="input pl-9" placeholder="https://example.com/login" value={url} onChange={(e) => setUrl(e.target.value)} required maxLength={2000} />
        </div>
        <button className="btn-primary">Analyze</button>
      </form>
      <div className="mt-2 flex flex-wrap gap-2 text-xs">
        <span className="text-slate-500">Try:</span>
        {['http://paypa1-secure-login.xyz/verify', 'https://www.microsoft.com', 'http://192.168.10.5/bank/login.php'].map((s) => (
          <button key={s} type="button" className="font-mono text-brand-400 hover:underline" onClick={() => setUrl(s)}>{s}</button>
        ))}
      </div>
      {err && <div className="mt-3"><Notice type="error">{err}</Notice></div>}
      {r && <ResultView r={r} />}
    </Card>
  );
}

const SAMPLE = {
  sender: 'HDFC Bank Support <alerts@hdfc-secure-verify.top>',
  subject: 'URGENT: Your account will be suspended',
  body: 'Dear Customer,\n\nWe noticed unusual activity on your net banking account. Your account will be suspended within 24 hours unless you verify your account immediately.\n\nClick here to confirm your identity and update your password and OTP: http://hdfc-secure-verify.top/login\n\nThank you,\nSupport Team',
};

function EmailAnalyzer() {
  const [f, setF] = useState({ sender: '', subject: '', body: '' });
  const [r, setR] = useState(null);
  const [err, setErr] = useState(null);
  const go = async (e) => {
    e.preventDefault();
    setErr(null);
    try { setR(await post('/api/phishing/analyze-email', f)); } catch (x) { setErr(x.message); }
  };
  return (
    <Card title="Email analyzer" subtitle="Check a suspicious email's sender, wording and links"
      action={<button className="btn-ghost btn-sm" onClick={() => setF(SAMPLE)}>Load sample</button>}>
      <form onSubmit={go} className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="From"><input className="input" value={f.sender} onChange={(e) => setF({ ...f, sender: e.target.value })} maxLength={200} /></Field>
          <Field label="Subject"><input className="input" value={f.subject} onChange={(e) => setF({ ...f, subject: e.target.value })} maxLength={300} /></Field>
        </div>
        <Field label="Email body"><textarea className="input min-h-[140px] font-mono text-xs" value={f.body} onChange={(e) => setF({ ...f, body: e.target.value })} required maxLength={20000} /></Field>
        <button className="btn-primary"><Mail className="h-4 w-4" /> Analyze email</button>
      </form>
      {err && <div className="mt-3"><Notice type="error">{err}</Notice></div>}
      {r && <ResultView r={r} />}
    </Card>
  );
}

function BreachChecker() {
  const [pw, setPw] = useState('');
  const [state, setState] = useState(null);
  const [busy, setBusy] = useState(false);
  const go = async (e) => {
    e.preventDefault();
    setBusy(true);
    setState(null);
    try {
      const r = await checkPasswordBreach(pw);
      setPw('');
      const rep = await post('/api/breach/report', { exposed: r.exposed, count: r.count });
      setState({ ...r, message: rep.message });
    } catch (x) {
      setState({ error: x.message });
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Credential exposure check" subtitle="Has this password appeared in a known data breach?">
      <form onSubmit={go} className="flex gap-2">
        <div className="relative flex-1">
          <KeyRound className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-slate-500" />
          <input className="input pl-9" type="password" autoComplete="off" placeholder="Enter a password to check" value={pw} onChange={(e) => setPw(e.target.value)} required />
        </div>
        <button className="btn-primary" disabled={busy}>{busy ? 'Checking…' : 'Check'}</button>
      </form>
      {state?.error && <div className="mt-3"><Notice type="error">{state.error}</Notice></div>}
      {state && !state.error && (
        <div className="mt-3">
          {state.exposed ? (
            <Notice type="error">
              This password appeared <strong>{state.count.toLocaleString()}</strong> times in known breaches. Stop using it. {state.message}
            </Notice>
          ) : (
            <Notice type="success">Not found in known breach data. Still, use a unique password for every site.</Notice>
          )}
        </div>
      )}
      <div className="mt-4 rounded-lg border border-navy-700 bg-navy-950/50 p-3 text-xs leading-relaxed text-slate-400">
        <p className="font-semibold text-slate-300">How your privacy is protected (k-anonymity)</p>
        Your browser creates a SHA-1 hash of the password and sends only the first 5 characters of that hash
        {state?.prefix && <> (this time: <code className="text-brand-400">{state.prefix}</code>)</>}. The breach database returns
        all hashes starting with those characters, and the match is checked here in your browser. The password is never sent to
        AccessShield or the breach service, and nothing is stored. Source: Have I Been Pwned – Pwned Passwords.
      </div>
    </Card>
  );
}

export default function Protection() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Phishing & Credential Protection</h1>
        <p className="page-sub">Check links, emails and passwords. Likely phishing and exposed passwords are reported to your security team.</p>
      </div>
      <div className="grid gap-6 xl:grid-cols-2">
        <div className="space-y-6"><UrlAnalyzer /><BreachChecker /></div>
        <EmailAnalyzer />
      </div>
    </div>
  );
}
