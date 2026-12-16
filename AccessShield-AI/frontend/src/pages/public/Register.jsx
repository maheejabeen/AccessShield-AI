import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { post } from '../../api/client';
import { Field, Notice } from '../../components/ui';
import PasswordStrength, { passwordChecks } from '../../components/PasswordStrength';
import { AuthShell } from './Login';

export default function Register() {
  const navigate = useNavigate();
  const [form, setForm] = useState({ fullName: '', email: '', department: '', password: '', confirm: '' });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const valid = passwordChecks(form.password, form.email, form.fullName).every((c) => c.ok) && form.password === form.confirm;

  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    if (form.password !== form.confirm) return setError('Passwords do not match.');
    setBusy(true);
    try {
      await post('/api/auth/register', {
        fullName: form.fullName,
        email: form.email,
        department: form.department,
        password: form.password,
      });
      navigate('/login', { state: { registered: true } });
    } catch (err) {
      setError(err.details?.length ? err.details.join(' • ') : err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthShell title="Create your account" subtitle="Employee accounts are created with standard (non-admin) access">
      <form onSubmit={submit} className="space-y-4">
        {error && <Notice type="error">{error}</Notice>}
        <Field label="Full name">
          <input className="input" value={form.fullName} onChange={set('fullName')} required minLength={2} maxLength={100} autoComplete="name" />
        </Field>
        <Field label="Work email">
          <input className="input" type="email" value={form.email} onChange={set('email')} required maxLength={150} autoComplete="email" />
        </Field>
        <Field label="Department (optional)">
          <input className="input" value={form.department} onChange={set('department')} maxLength={100} />
        </Field>
        <Field label="Password">
          <input className="input" type="password" value={form.password} onChange={set('password')} required maxLength={128} autoComplete="new-password" />
          <PasswordStrength password={form.password} email={form.email} name={form.fullName} />
        </Field>
        <Field label="Confirm password">
          <input className="input" type="password" value={form.confirm} onChange={set('confirm')} required maxLength={128} autoComplete="new-password" />
          {form.confirm && form.confirm !== form.password && <span className="mt-1 block text-xs text-red-400">Passwords do not match</span>}
        </Field>
        <button className="btn-primary w-full" disabled={busy || !valid}>{busy ? 'Creating account…' : 'Create account'}</button>
        <p className="text-xs text-slate-500">
          New passwords are also checked against known data breaches using a privacy-preserving method (only a partial hash is used).
        </p>
      </form>
      <p className="mt-5 text-center text-sm text-slate-400">
        Already have an account? <Link to="/login" className="font-medium text-brand-400 hover:underline">Sign in</Link>
      </p>
    </AuthShell>
  );
}
