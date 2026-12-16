import { useEffect, useState } from 'react';
import { Save } from 'lucide-react';
import { get, put } from '../../api/client';
import { Card, Empty, Notice, SeverityBadge, Spinner, Toggle } from '../../components/ui';
import { fmtDate } from '../../utils/format';

function RuleRow({ rule, onSaved }) {
  const [r, setR] = useState(rule);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const dirty = JSON.stringify(r) !== JSON.stringify(rule);
  const save = async () => {
    setBusy(true);
    setErr(null);
    try {
      onSaved(await put(`/api/admin/rules/${rule.ruleKey}`, { enabled: r.enabled, threshold: Number(r.threshold), windowMinutes: Number(r.windowMinutes), severity: r.severity }));
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="grid gap-4 border-b border-navy-800 px-5 py-4 lg:grid-cols-12 lg:items-center">
      <div className="lg:col-span-5">
        <div className="flex items-center gap-2">
          <Toggle checked={r.enabled} onChange={(v) => setR({ ...r, enabled: v })} label={`Enable ${rule.name}`} />
          <p className="font-medium text-white">{rule.name}</p>
          <SeverityBadge severity={r.severity} />
        </div>
        <p className="mt-1 text-xs text-slate-400">{rule.description}</p>
        {err && <p className="mt-1 text-xs text-red-400">{err}</p>}
      </div>
      <label className="lg:col-span-2">
        <span className="label">{rule.thresholdLabel}</span>
        <input className="input" type="number" min={0} value={r.threshold} onChange={(e) => setR({ ...r, threshold: e.target.value })} />
      </label>
      <label className="lg:col-span-2">
        <span className="label">Window (minutes)</span>
        <input className="input" type="number" min={0} value={r.windowMinutes} onChange={(e) => setR({ ...r, windowMinutes: e.target.value })} />
      </label>
      <label className="lg:col-span-2">
        <span className="label">Severity</span>
        <select className="input" value={r.severity} onChange={(e) => setR({ ...r, severity: e.target.value })}>
          {['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((s) => <option key={s}>{s}</option>)}
        </select>
      </label>
      <div className="lg:col-span-1 lg:text-right">
        <button className="btn-primary btn-sm" disabled={!dirty || busy} onClick={save}><Save className="h-3.5 w-3.5" /> Save</button>
      </div>
    </div>
  );
}

export default function SecuritySettings() {
  const [rules, setRules] = useState(null);
  const [saved, setSaved] = useState(null);
  const [messages, setMessages] = useState([]);

  useEffect(() => {
    get('/api/admin/rules').then(setRules).catch(() => {});
    get('/api/admin/contact-messages').then(setMessages).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Security Settings</h1>
        <p className="page-sub">Tune the rule-based detection engine for your organization. Changes apply immediately.</p>
      </div>
      {saved && <Notice type="success" onClose={() => setSaved(null)}>Rule “{saved}” saved and logged in the audit trail.</Notice>}
      <Card title="Detection rules" bodyClass="p-0">
        {!rules ? <Spinner /> : rules.map((r) => (
          <RuleRow key={r.ruleKey + JSON.stringify(r)} rule={r} onSaved={(nr) => { setRules(rules.map((x) => (x.ruleKey === nr.ruleKey ? nr : x))); setSaved(nr.name); }} />
        ))}
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Platform security controls (always on)">
          <ul className="space-y-2 text-sm text-slate-300">
            <li>• Passwords: BCrypt (cost 12), min 10 chars, mixed case, number, symbol, breach check</li>
            <li>• Sessions: signed JWT (HS256), server-side revocation, 30-minute lifetime (configurable)</li>
            <li>• MFA secrets encrypted with AES-256-GCM</li>
            <li>• Role is loaded from the database on every request (not trusted from the token)</li>
            <li>• Parameterized queries (JPA), input inspection for SQLi/XSS, strict CORS, security headers</li>
            <li>• Hash-chained, tamper-evident audit log</li>
          </ul>
        </Card>
        <Card title="Support inbox" subtitle="Messages from the Contact page" bodyClass="p-0">
          <ul className="max-h-72 divide-y divide-navy-800 overflow-y-auto">
            {messages.length === 0 && <Empty text="No messages." />}
            {messages.map((m) => (
              <li key={m.id} className="px-5 py-3">
                <div className="flex justify-between gap-2 text-sm"><span className="font-medium text-slate-200">{m.name} · {m.topic}</span><span className="text-xs text-slate-500">{fmtDate(m.createdAt)}</span></div>
                <p className="text-xs text-slate-500">{m.email}{m.company ? ` · ${m.company}` : ''}</p>
                <p className="mt-1 whitespace-pre-wrap text-sm text-slate-400">{m.message}</p>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}
