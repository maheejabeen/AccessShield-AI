import { useState } from 'react';
import { LifeBuoy, Mail, MessageSquare } from 'lucide-react';
import { post } from '../../api/client';
import { Field, Notice } from '../../components/ui';

export default function Contact() {
  const [form, setForm] = useState({ name: '', email: '', company: '', topic: 'Demo request', message: '' });
  const [status, setStatus] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setStatus(null);
    try {
      const r = await post('/api/public/contact', form);
      setStatus({ type: 'success', text: r.message });
      setForm({ name: '', email: '', company: '', topic: 'Demo request', message: '' });
    } catch (err) {
      setStatus({ type: 'error', text: err.details?.length ? err.details.join(' • ') : err.message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto grid max-w-6xl gap-10 px-5 py-16 lg:grid-cols-5">
      <div className="lg:col-span-2">
        <p className="text-xs font-semibold uppercase tracking-[0.2em] text-brand-400">Contact & Support</p>
        <h1 className="mt-3 text-4xl font-bold text-white">Talk to us</h1>
        <p className="mt-4 text-slate-400">Request a demo, ask about plans, or get help with your deployment.</p>
        <div className="mt-8 space-y-4">
          {[
            [MessageSquare, 'Sales & demos', 'Tell us about your organization and we will set up a walkthrough.'],
            [LifeBuoy, 'Technical support', 'Existing customers: include your organization name and the issue.'],
            [Mail, 'Security disclosures', 'Found a vulnerability? Please report it privately through this form.'],
          ].map(([Icon, t, d]) => (
            <div key={t} className="flex gap-3">
              <Icon className="mt-0.5 h-5 w-5 text-brand-400" />
              <div>
                <p className="font-medium text-white">{t}</p>
                <p className="text-sm text-slate-400">{d}</p>
              </div>
            </div>
          ))}
        </div>
      </div>
      <form onSubmit={submit} className="card space-y-4 p-6 lg:col-span-3">
        {status && <Notice type={status.type}>{status.text}</Notice>}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Name"><input className="input" value={form.name} onChange={set('name')} required maxLength={100} /></Field>
          <Field label="Work email"><input className="input" type="email" value={form.email} onChange={set('email')} required maxLength={150} /></Field>
          <Field label="Company"><input className="input" value={form.company} onChange={set('company')} maxLength={120} /></Field>
          <Field label="Topic">
            <select className="input" value={form.topic} onChange={set('topic')}>
              {['Demo request', 'Pricing', 'Technical support', 'Security disclosure', 'Other'].map((t) => <option key={t}>{t}</option>)}
            </select>
          </Field>
        </div>
        <Field label="Message"><textarea className="input min-h-[140px]" value={form.message} onChange={set('message')} required minLength={10} maxLength={2000} /></Field>
        <button className="btn-primary" disabled={busy}>{busy ? 'Sending…' : 'Send message'}</button>
      </form>
    </div>
  );
}
