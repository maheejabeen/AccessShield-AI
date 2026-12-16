import { useCallback, useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';
import QRCode from 'qrcode';
import { CheckCircle2, FileLock2, FileText, KeyRound, Laptop, LogOut, ShieldAlert, ShieldCheck, Smartphone } from 'lucide-react';
import { del, get, post } from '../../api/client';
import { useAuth } from '../../context/AuthContext';
import { Card, Empty, Field, Modal, Notice, SeverityBadge, Spinner, StatusBadge } from '../../components/ui';
import PasswordStrength from '../../components/PasswordStrength';
import { fmtDate, fmtRelative, pretty } from '../../utils/format';

function ScoreRing({ score }) {
  const r = 42;
  const c = 2 * Math.PI * r;
  const color = score >= 80 ? '#34d399' : score >= 60 ? '#f5b544' : '#ef4444';
  return (
    <svg viewBox="0 0 100 100" className="h-28 w-28">
      <circle cx="50" cy="50" r={r} stroke="#172b50" strokeWidth="9" fill="none" />
      <circle cx="50" cy="50" r={r} stroke={color} strokeWidth="9" fill="none" strokeLinecap="round"
        strokeDasharray={c} strokeDashoffset={c - (c * score) / 100} transform="rotate(-90 50 50)" />
      <text x="50" y="55" textAnchor="middle" className="fill-white text-[22px] font-bold">{score}</text>
    </svg>
  );
}

export function ChangePasswordForm({ onDone, forced = false }) {
  const { user } = useAuth();
  const [form, setForm] = useState({ currentPassword: '', newPassword: '', confirm: '' });
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault();
    if (form.newPassword !== form.confirm) return setMsg({ type: 'error', text: 'New passwords do not match.' });
    setBusy(true);
    setMsg(null);
    try {
      const r = await post('/api/me/password', { currentPassword: form.currentPassword, newPassword: form.newPassword });
      setMsg({ type: 'success', text: r.message });
      setForm({ currentPassword: '', newPassword: '', confirm: '' });
      onDone?.();
    } catch (err) {
      setMsg({ type: 'error', text: err.message });
    } finally {
      setBusy(false);
    }
  };
  return (
    <form onSubmit={submit} className="space-y-3">
      {msg && <Notice type={msg.type}>{msg.text}</Notice>}
      <Field label={forced ? 'Temporary password' : 'Current password'}>
        <input className="input" type="password" autoComplete="current-password" value={form.currentPassword}
          onChange={(e) => setForm({ ...form, currentPassword: e.target.value })} required />
      </Field>
      <Field label="New password">
        <input className="input" type="password" autoComplete="new-password" value={form.newPassword}
          onChange={(e) => setForm({ ...form, newPassword: e.target.value })} required maxLength={128} />
        <PasswordStrength password={form.newPassword} email={user?.email} name={user?.fullName} />
      </Field>
      <Field label="Confirm new password">
        <input className="input" type="password" autoComplete="new-password" value={form.confirm}
          onChange={(e) => setForm({ ...form, confirm: e.target.value })} required maxLength={128} />
      </Field>
      <button className="btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Change password'}</button>
    </form>
  );
}

function MfaCard({ enabled, onChange }) {
  const [setup, setSetup] = useState(null);
  const [qr, setQr] = useState(null);
  const [code, setCode] = useState('');
  const [msg, setMsg] = useState(null);
  const [disableOpen, setDisableOpen] = useState(false);

  const start = async () => {
    setMsg(null);
    try {
      const s = await post('/api/me/mfa/setup');
      setSetup(s);
      setQr(await QRCode.toDataURL(s.otpauthUri, { margin: 1, width: 180, color: { dark: '#0a1428', light: '#ffffff' } }));
    } catch (err) {
      setMsg({ type: 'error', text: err.message });
    }
  };
  const enable = async (e) => {
    e.preventDefault();
    try {
      await post('/api/me/mfa/enable', { code });
      setSetup(null);
      setCode('');
      setMsg({ type: 'success', text: 'MFA enabled. You will be asked for a code at every sign in.' });
      onChange();
    } catch (err) {
      setMsg({ type: 'error', text: err.message });
    }
  };
  const disable = async (e) => {
    e.preventDefault();
    try {
      await post('/api/me/mfa/disable', { code });
      setDisableOpen(false);
      setCode('');
      setMsg({ type: 'warning', text: 'MFA disabled. Your account is now protected by password only.' });
      onChange();
    } catch (err) {
      setMsg({ type: 'error', text: err.message });
    }
  };

  return (
    <Card title="Multi-factor authentication" subtitle="Authenticator app (Google / Microsoft Authenticator, etc.)">
      {msg && <div className="mb-3"><Notice type={msg.type}>{msg.text}</Notice></div>}
      {enabled ? (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="flex items-center gap-2 text-sm text-emerald-300"><ShieldCheck className="h-5 w-5" /> MFA is on for your account.</p>
          <button className="btn-secondary btn-sm" onClick={() => { setDisableOpen(true); setCode(''); }}>Turn off</button>
        </div>
      ) : setup ? (
        <form onSubmit={enable} className="flex flex-col gap-4 sm:flex-row">
          {qr && <img src={qr} alt="MFA QR code" className="h-44 w-44 rounded-lg bg-white p-1" />}
          <div className="flex-1 space-y-3">
            <p className="text-sm text-slate-300">1. Scan the QR code with your authenticator app.</p>
            <p className="text-xs text-slate-500">Cannot scan? Enter this key manually:</p>
            <code className="block break-all rounded bg-navy-950 px-2 py-1.5 font-mono text-xs text-brand-400">{setup.secret}</code>
            <p className="text-sm text-slate-300">2. Enter the 6-digit code shown in the app.</p>
            <input className="input max-w-[180px] font-mono tracking-[0.3em]" inputMode="numeric" maxLength={6} value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))} required />
            <div className="flex gap-2">
              <button className="btn-primary btn-sm" disabled={code.length !== 6}>Verify & enable</button>
              <button type="button" className="btn-ghost btn-sm" onClick={() => setSetup(null)}>Cancel</button>
            </div>
          </div>
        </form>
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="flex items-center gap-2 text-sm text-amber-300"><ShieldAlert className="h-5 w-5" /> MFA is off. A stolen password is enough to sign in.</p>
          <button className="btn-primary btn-sm" onClick={start}><Smartphone className="h-4 w-4" /> Set up MFA</button>
        </div>
      )}
      <Modal open={disableOpen} title="Turn off MFA" onClose={() => setDisableOpen(false)}>
        <form onSubmit={disable} className="space-y-3">
          <p className="text-sm text-slate-400">Enter a current code from your authenticator app to confirm.</p>
          <input className="input font-mono tracking-[0.3em]" inputMode="numeric" maxLength={6} value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))} required />
          <button className="btn-danger w-full" disabled={code.length !== 6}>Turn off MFA</button>
        </form>
      </Modal>
    </Card>
  );
}

function ResourceTester() {
  const [result, setResult] = useState(null);
  const open = async (path, name) => {
    try {
      const r = await get(path);
      setResult({ ok: true, name, text: r.content });
    } catch (err) {
      setResult({ ok: false, name, text: `${err.status} – ${err.message} This attempt was recorded and administrators were alerted.` });
    }
  };
  return (
    <Card title="Protected resources" subtitle="Role-based access control in action">
      <div className="grid gap-3 sm:grid-cols-2">
        <button className="btn-secondary justify-start" onClick={() => open('/api/resources/employee/handbook', 'Employee Handbook')}>
          <FileText className="h-4 w-4 text-brand-400" /> Employee Handbook
        </button>
        <button className="btn-secondary justify-start" onClick={() => open('/api/resources/admin/finance-report', 'Finance Report')}>
          <FileLock2 className="h-4 w-4 text-red-400" /> Confidential Finance Report
        </button>
      </div>
      {result && (
        <div className="mt-3">
          <Notice type={result.ok ? 'success' : 'error'}>
            <strong>{result.name}:</strong> {result.text}
          </Notice>
        </div>
      )}
    </Card>
  );
}

export default function UserDashboard() {
  const { refresh } = useAuth();
  const location = useLocation();
  const [overview, setOverview] = useState(null);
  const [sessions, setSessions] = useState([]);
  const [activity, setActivity] = useState([]);
  const [notices] = useState(() => {
    const n = JSON.parse(sessionStorage.getItem('as_login_notices') || '[]');
    sessionStorage.removeItem('as_login_notices');
    return n;
  });

  const load = useCallback(async () => {
    const [o, s, a] = await Promise.all([get('/api/me/overview'), get('/api/me/sessions'), get('/api/me/activity')]);
    setOverview(o);
    setSessions(s);
    setActivity(a);
  }, []);

  useEffect(() => {
    load().catch(() => {});
  }, [load]);

  if (!overview) return <Spinner />;
  const u = overview.user;

  const revoke = async (id) => {
    await del(`/api/me/sessions/${id}`);
    load();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Welcome, {u.fullName.split(' ')[0]}</h1>
        <p className="page-sub">Your account security at a glance.</p>
      </div>
      {location.state?.denied && <Notice type="error">That page is for administrators only. The attempt was blocked.</Notice>}
      {notices.map((n) => <Notice key={n} type="warning">{n}</Notice>)}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Security score">
          <div className="flex items-center gap-5">
            <ScoreRing score={overview.securityScore} />
            <ul className="space-y-1.5 text-sm">
              {overview.tips.map((t) => <li key={t} className="text-slate-400">• {t}</li>)}
            </ul>
          </div>
        </Card>
        <Card title="Account">
          <dl className="grid grid-cols-2 gap-y-2.5 text-sm">
            <dt className="text-slate-500">Email</dt><dd className="truncate text-slate-200">{u.email}</dd>
            <dt className="text-slate-500">Role</dt><dd><StatusBadge value={u.role} /></dd>
            <dt className="text-slate-500">Status</dt><dd><StatusBadge value={u.status} /></dd>
            <dt className="text-slate-500">Department</dt><dd className="text-slate-200">{u.department || '—'}</dd>
            <dt className="text-slate-500">Last sign in</dt><dd className="text-slate-200">{fmtDate(u.lastLoginAt)}</dd>
            <dt className="text-slate-500">From IP</dt><dd className="font-mono text-xs text-slate-200">{u.lastLoginIp || '—'}</dd>
          </dl>
        </Card>
        <Card title="Known devices" subtitle="Sign-ins from new devices raise an alert">
          <ul className="space-y-2">
            {overview.knownDevices.length === 0 && <Empty text="No devices yet." />}
            {overview.knownDevices.map((d, i) => (
              <li key={i} className="flex items-center gap-3 text-sm">
                <Laptop className="h-4 w-4 text-brand-400" />
                <span className="flex-1 text-slate-200">{d.label}</span>
                <span className="text-xs text-slate-500">{fmtRelative(d.lastSeenAt)}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <MfaCard enabled={u.mfaEnabled} onChange={() => { load(); refresh(); }} />
        <ResourceTester />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Active sessions" subtitle="Sign out any session you do not recognise" bodyClass="p-0">
          <ul className="divide-y divide-navy-800">
            {sessions.map((s) => (
              <li key={s.id} className="flex items-center gap-3 px-5 py-3">
                <Laptop className="h-4 w-4 text-slate-400" />
                <div className="min-w-0 flex-1">
                  <p className="text-sm text-slate-200">{s.device} {s.current && <span className="chip ml-1 bg-emerald-500/15 text-emerald-300">This session</span>}</p>
                  <p className="text-xs text-slate-500"><span className="font-mono">{s.ipAddress}</span> · started {fmtRelative(s.createdAt)}</p>
                </div>
                {!s.current && (
                  <button className="btn-ghost btn-sm" onClick={() => revoke(s.id)}><LogOut className="h-3.5 w-3.5" /> Sign out</button>
                )}
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Change password" subtitle="Other sessions are signed out after a change">
          <ChangePasswordForm onDone={load} />
        </Card>
      </div>

      <Card title="Recent account activity" bodyClass="p-0">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead><tr className="table-head"><th className="px-5 py-2.5">Time</th><th className="px-5 py-2.5">Event</th><th className="px-5 py-2.5">Severity</th><th className="px-5 py-2.5">IP</th><th className="px-5 py-2.5">Details</th></tr></thead>
            <tbody>
              {activity.map((e) => (
                <tr key={e.id} className="table-row">
                  <td className="whitespace-nowrap px-5 py-2.5 text-slate-400">{fmtDate(e.createdAt)}</td>
                  <td className="px-5 py-2.5 text-slate-200">
                    <span className="flex items-center gap-1.5">
                      {e.outcome === 'SUCCESS' ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" /> : <KeyRound className="h-3.5 w-3.5 text-slate-500" />}
                      {pretty(e.eventType)}
                    </span>
                  </td>
                  <td className="px-5 py-2.5"><SeverityBadge severity={e.severity} /></td>
                  <td className="px-5 py-2.5 font-mono text-xs text-slate-400">{e.ipAddress}</td>
                  <td className="max-w-md truncate px-5 py-2.5 text-slate-400" title={e.details}>{e.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {activity.length === 0 && <Empty />}
        </div>
      </Card>
    </div>
  );
}
