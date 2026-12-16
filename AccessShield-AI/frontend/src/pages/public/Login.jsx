import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { KeyRound, Lock, Mail, ShieldCheck } from 'lucide-react';
import { post } from '../../api/client';
import { useAuth } from '../../context/AuthContext';
import { ShieldMark } from '../../components/Logo';
import { Field, Notice } from '../../components/ui';

export function AuthShell({ title, subtitle, children }) {
  return (
    <div className="grid-bg flex min-h-[calc(100vh-4rem)] items-center justify-center px-4 py-12">
      <div className="w-full max-w-md">
        <div className="mb-6 text-center">
          <ShieldMark className="mx-auto h-12 w-12" />
          <h1 className="mt-4 text-2xl font-bold text-white">{title}</h1>
          <p className="mt-1 text-sm text-slate-400">{subtitle}</p>
        </div>
        <div className="card p-6 shadow-2xl shadow-black/40">{children}</div>
      </div>
    </div>
  );
}

export default function Login() {
  const { acceptLogin, notice, setNotice } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [mfaToken, setMfaToken] = useState(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const finish = (res) => {
    acceptLogin(res);
    const notices = res.securityNotices || [];
    if (notices.length) sessionStorage.setItem('as_login_notices', JSON.stringify(notices));
    if (res.user.mustChangePassword) return navigate('/change-password', { replace: true });
    const dest = location.state?.from || (res.user.role === 'ADMIN' ? '/app/admin' : '/app');
    navigate(dest, { replace: true });
  };

  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await post('/api/auth/login', { email, password });
      if (res.mfaRequired) {
        setMfaToken(res.mfaToken);
        setPassword('');
      } else finish(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const submitMfa = async (e) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      finish(await post('/api/auth/mfa/verify', { mfaToken, code }));
    } catch (err) {
      setError(err.message);
      if (err.code === 'MFA_TOKEN_INVALID' || err.code === 'ACCOUNT_LOCKED') setMfaToken(null);
    } finally {
      setBusy(false);
    }
  };

  if (mfaToken) {
    return (
      <AuthShell title="Two-step verification" subtitle="Enter the 6-digit code from your authenticator app">
        <form onSubmit={submitMfa} className="space-y-4">
          {error && <Notice type="error">{error}</Notice>}
          <Field label="Verification code">
            <div className="relative">
              <KeyRound className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-slate-500" />
              <input
                className="input pl-9 font-mono text-lg tracking-[0.4em]"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
                autoFocus
                required
              />
            </div>
          </Field>
          <button className="btn-primary w-full" disabled={busy || code.length !== 6}>{busy ? 'Verifying…' : 'Verify and sign in'}</button>
          <button type="button" className="btn-ghost w-full" onClick={() => setMfaToken(null)}>Back</button>
        </form>
      </AuthShell>
    );
  }

  return (
    <AuthShell title="Sign in to AccessShield" subtitle="Security console for your organization">
      <form onSubmit={submit} className="space-y-4">
        {location.state?.registered && !error && <Notice type="success">Account created. Please sign in.</Notice>}
        {notice && <Notice type="warning">{notice}</Notice>}
        {error && <Notice type="error">{error}</Notice>}
        <Field label="Work email">
          <div className="relative">
            <Mail className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-slate-500" />
            <input className="input pl-9" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required maxLength={150} />
          </div>
        </Field>
        <Field label="Password">
          <div className="relative">
            <Lock className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-slate-500" />
            <input className="input pl-9" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required maxLength={128} />
          </div>
        </Field>
        <button className="btn-primary w-full" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
        <p className="text-center text-xs text-slate-500">
          Forgot your password or lost your MFA device? Ask your administrator to reset it from User Management.
        </p>
      </form>
      <div className="mt-6 flex items-center gap-2 rounded-lg border border-navy-700 bg-navy-950/50 p-3 text-xs text-slate-400">
        <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
        Repeated failed attempts lock the account and alert administrators.
      </div>
      <p className="mt-5 text-center text-sm text-slate-400">
        New to AccessShield? <Link to="/register" className="font-medium text-brand-400 hover:underline">Create an account</Link>
      </p>
    </AuthShell>
  );
}
