import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { CheckCheck, Download, Eye, Fingerprint, LogOut, RefreshCw, Search, ShieldCheck, ShieldX, UserX } from 'lucide-react';
import { api, get, post, qs } from '../../api/client';
import { Card, Empty, Field, Modal, Notice, SeverityBadge, SimBadge, Spinner, StatusBadge } from '../../components/ui';
import { downloadFile, fmtDate, fmtRelative, pretty } from '../../utils/format';

function AlertDetail({ id, onClose, onChanged }) {
  const [d, setD] = useState(null);
  const [note, setNote] = useState('');
  const [msg, setMsg] = useState(null);
  const load = useCallback(() => get(`/api/admin/alerts/${id}`).then(setD), [id]);
  useEffect(() => { load().catch((e) => setMsg({ type: 'error', text: e.message })); }, [load]);

  const act = async (path, body) => {
    setMsg(null);
    try {
      const r = await post(`/api/admin/alerts/${id}/${path}`, body);
      setMsg({ type: 'success', text: r.message || 'Done.' });
      await load();
      onChanged();
    } catch (e) {
      setMsg({ type: 'error', text: e.message });
    }
  };

  return (
    <Modal open title={`Alert #${id}`} onClose={onClose} width="max-w-3xl">
      {!d ? <Spinner /> : (
        <div className="space-y-4">
          {msg && <Notice type={msg.type}>{msg.text}</Notice>}
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={d.alert.severity} />
            <StatusBadge value={d.alert.status} />
            {d.alert.simulated && <SimBadge />}
            <span className="text-xs text-slate-500">Rule: {d.alert.ruleKey}</span>
          </div>
          <h2 className="text-lg font-semibold text-white">{d.alert.title}</h2>
          <p className="text-sm text-slate-300">{d.alert.description}</p>
          <dl className="grid grid-cols-2 gap-3 rounded-lg border border-navy-700 bg-navy-950/50 p-4 text-sm sm:grid-cols-4">
            <div><dt className="label">Affected user</dt><dd className="truncate text-slate-200">{d.alert.affectedUser || '—'}</dd></div>
            <div><dt className="label">Source IP</dt><dd className="font-mono text-slate-200">{d.alert.sourceIp || '—'}</dd></div>
            <div><dt className="label">Resource</dt><dd className="truncate text-slate-200">{d.alert.affectedResource || '—'}</dd></div>
            <div><dt className="label">Occurrences</dt><dd className="text-slate-200">{d.alert.occurrences}</dd></div>
            <div><dt className="label">First seen</dt><dd className="text-slate-200">{fmtDate(d.alert.createdAt)}</dd></div>
            <div><dt className="label">Last seen</dt><dd className="text-slate-200">{fmtDate(d.alert.lastSeenAt)}</dd></div>
            {d.user && <div><dt className="label">Account status</dt><dd><StatusBadge value={d.user.status} /></dd></div>}
            {d.user && <div><dt className="label">Risk score</dt><dd className="text-red-300">{d.user.riskScore}/100</dd></div>}
          </dl>
          <div className="rounded-lg border border-brand-500/30 bg-brand-500/10 p-4">
            <p className="label text-brand-400">Recommended response</p>
            <p className="text-sm text-blue-100">{d.alert.recommendedAction}</p>
          </div>
          {d.alert.status === 'RESOLVED' ? (
            <Notice type="success">Resolved by {d.alert.resolvedBy} on {fmtDate(d.alert.resolvedAt)}{d.alert.resolutionNote ? ` — "${d.alert.resolutionNote}"` : ''}</Notice>
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-2">
                {d.alert.status === 'OPEN' && <button className="btn-secondary btn-sm" onClick={() => act('acknowledge')}><Eye className="h-3.5 w-3.5" /> Acknowledge</button>}
                {d.user && <button className="btn-secondary btn-sm" onClick={() => act('revoke-sessions')}><LogOut className="h-3.5 w-3.5" /> Revoke user's sessions</button>}
                {d.user && d.user.status !== 'SUSPENDED' && <button className="btn-danger btn-sm" onClick={() => act('suspend-user')}><UserX className="h-3.5 w-3.5" /> Suspend account</button>}
              </div>
              <div className="flex gap-2">
                <input className="input" placeholder="Resolution note (optional)" value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} />
                <button className="btn-primary whitespace-nowrap" onClick={() => act('resolve', { note })}><CheckCheck className="h-4 w-4" /> Resolve</button>
              </div>
            </div>
          )}
          {d.relatedEvents?.length > 0 && (
            <div>
              <p className="label">Recent events for this account</p>
              <div className="max-h-56 overflow-y-auto rounded-lg border border-navy-700">
                <table className="w-full text-xs">
                  <tbody>
                    {d.relatedEvents.map((e) => (
                      <tr key={e.id} className="table-row">
                        <td className="whitespace-nowrap px-3 py-2 text-slate-500">{fmtDate(e.createdAt)}</td>
                        <td className="px-3 py-2 text-slate-200">{pretty(e.eventType)}</td>
                        <td className="px-3 py-2 font-mono text-slate-400">{e.ipAddress}</td>
                        <td className="truncate px-3 py-2 text-slate-400">{e.details}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

function AlertsTab() {
  const [params, setParams] = useSearchParams();
  const [filters, setFilters] = useState({ status: '', severity: '', includeSimulated: true });
  const [page, setPage] = useState(0);
  const [data, setData] = useState(null);
  const selected = params.get('alert');

  const load = useCallback(() => {
    get('/api/admin/alerts' + qs({ ...filters, page, size: 15 })).then(setData).catch(() => {});
  }, [filters, page]);
  useEffect(() => {
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [load]);

  return (
    <Card bodyClass="p-0">
      <div className="flex flex-wrap items-center gap-2 border-b border-navy-700 p-4">
        <select className="input w-auto" value={filters.status} onChange={(e) => { setPage(0); setFilters({ ...filters, status: e.target.value }); }}>
          <option value="">All statuses</option><option value="OPEN">Open</option><option value="ACKNOWLEDGED">Acknowledged</option><option value="RESOLVED">Resolved</option>
        </select>
        <select className="input w-auto" value={filters.severity} onChange={(e) => { setPage(0); setFilters({ ...filters, severity: e.target.value }); }}>
          <option value="">All severities</option>{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => <option key={s}>{s}</option>)}
        </select>
        <select className="input w-auto" value={String(filters.includeSimulated)} onChange={(e) => { setPage(0); setFilters({ ...filters, includeSimulated: e.target.value === 'true' }); }}>
          <option value="true">Real + simulated</option><option value="false">Real only</option>
        </select>
        <button className="btn-ghost btn-sm ml-auto" onClick={load}><RefreshCw className="h-3.5 w-3.5" /> Refresh</button>
      </div>
      {!data ? <Spinner /> : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="table-head">
                <th className="px-4 py-2.5">Severity</th><th className="px-4 py-2.5">Alert</th><th className="px-4 py-2.5">Affected</th>
                <th className="px-4 py-2.5">Count</th><th className="px-4 py-2.5">Status</th><th className="px-4 py-2.5">Last seen</th><th className="px-4 py-2.5" />
              </tr></thead>
              <tbody>
                {data.content.map((a) => (
                  <tr key={a.id} className="table-row cursor-pointer" onClick={() => setParams({ alert: a.id })}>
                    <td className="px-4 py-3"><SeverityBadge severity={a.severity} /></td>
                    <td className="max-w-md px-4 py-3"><p className="truncate text-slate-200">{a.title}</p>{a.simulated && <SimBadge />}</td>
                    <td className="px-4 py-3 text-xs text-slate-400"><p className="truncate">{a.affectedUser || '—'}</p><p className="font-mono">{a.sourceIp}</p></td>
                    <td className="px-4 py-3 text-slate-300">{a.occurrences}</td>
                    <td className="px-4 py-3"><StatusBadge value={a.status} /></td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-400">{fmtRelative(a.lastSeenAt)}</td>
                    <td className="px-4 py-3 text-right text-xs font-medium text-brand-400">Details</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data.content.length === 0 && <Empty text="No alerts match these filters." />}
          </div>
          <Pager page={data.number} total={data.totalPages} onPage={setPage} count={data.totalElements} />
        </>
      )}
      {selected && <AlertDetail id={selected} onClose={() => setParams({})} onChanged={load} />}
    </Card>
  );
}

function Pager({ page, total, onPage, count }) {
  return (
    <div className="flex items-center justify-between border-t border-navy-700 px-4 py-3 text-xs text-slate-400">
      <span>{count} total</span>
      <div className="flex items-center gap-2">
        <button className="btn-secondary btn-sm" disabled={page <= 0} onClick={() => onPage(page - 1)}>Previous</button>
        <span>Page {total === 0 ? 0 : page + 1} of {total}</span>
        <button className="btn-secondary btn-sm" disabled={page + 1 >= total} onClick={() => onPage(page + 1)}>Next</button>
      </div>
    </div>
  );
}

function EventsTab() {
  const [meta, setMeta] = useState({ types: [], severities: [], outcomes: [] });
  const empty = { type: '', severity: '', outcome: '', email: '', ip: '', q: '', simulated: '', from: '', to: '' };
  const [f, setF] = useState(empty);
  const [applied, setApplied] = useState(empty);
  const [page, setPage] = useState(0);
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);

  useEffect(() => { get('/api/admin/events/types').then(setMeta).catch(() => {}); }, []);
  useEffect(() => {
    setErr(null);
    get('/api/admin/events' + qs({ ...applied, page, size: 25 })).then(setData).catch((e) => setErr(e.message));
  }, [applied, page]);

  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  return (
    <Card bodyClass="p-0">
      <form className="grid gap-2 border-b border-navy-700 p-4 sm:grid-cols-3 xl:grid-cols-6"
        onSubmit={(e) => { e.preventDefault(); setPage(0); setApplied(f); }}>
        <select className="input" value={f.type} onChange={set('type')}><option value="">All event types</option>{meta.types.map((t) => <option key={t} value={t}>{pretty(t)}</option>)}</select>
        <select className="input" value={f.severity} onChange={set('severity')}><option value="">All severities</option>{meta.severities.map((t) => <option key={t}>{t}</option>)}</select>
        <select className="input" value={f.outcome} onChange={set('outcome')}><option value="">All outcomes</option>{meta.outcomes.map((t) => <option key={t}>{t}</option>)}</select>
        <input className="input" placeholder="User email" value={f.email} onChange={set('email')} maxLength={150} />
        <input className="input" placeholder="IP address" value={f.ip} onChange={set('ip')} maxLength={64} />
        <select className="input" value={f.simulated} onChange={set('simulated')}><option value="">Real + simulated</option><option value="false">Real only</option><option value="true">Simulated only</option></select>
        <input className="input" type="date" value={f.from} onChange={set('from')} aria-label="From date" />
        <input className="input" type="date" value={f.to} onChange={set('to')} aria-label="To date" />
        <div className="relative sm:col-span-2">
          <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-slate-500" />
          <input className="input pl-9" placeholder="Search details / resource" value={f.q} onChange={set('q')} maxLength={100} />
        </div>
        <div className="flex gap-2 xl:col-span-2">
          <button className="btn-primary flex-1">Apply filters</button>
          <button type="button" className="btn-secondary" onClick={() => { setF(empty); setApplied(empty); setPage(0); }}>Clear</button>
        </div>
      </form>
      {err && <div className="p-4"><Notice type="error">{err}</Notice></div>}
      {!data ? <Spinner /> : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="table-head">
                <th className="px-4 py-2.5">#</th><th className="px-4 py-2.5">Time</th><th className="px-4 py-2.5">Event</th><th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Outcome</th><th className="px-4 py-2.5">User</th><th className="px-4 py-2.5">IP</th><th className="px-4 py-2.5">Details</th>
              </tr></thead>
              <tbody>
                {data.content.map((e) => (
                  <tr key={e.id} className="table-row align-top">
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-500">{e.id}</td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-xs text-slate-400">{fmtDate(e.createdAt)}</td>
                    <td className="px-4 py-2.5 text-slate-200">{pretty(e.eventType)} {e.simulated && <span className="text-[10px] font-semibold text-fuchsia-300">SIM</span>}</td>
                    <td className="px-4 py-2.5"><SeverityBadge severity={e.severity} /></td>
                    <td className="px-4 py-2.5"><StatusBadge value={e.outcome} /></td>
                    <td className="max-w-[180px] truncate px-4 py-2.5 text-xs text-slate-300">{e.userEmail || '—'}</td>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-400">{e.ipAddress}</td>
                    <td className="max-w-sm px-4 py-2.5 text-xs text-slate-400"><p className="line-clamp-2" title={e.details}>{e.details}</p><p className="text-slate-600">{e.resource}</p></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data.content.length === 0 && <Empty text="No events match these filters." />}
          </div>
          <Pager page={data.number} total={data.totalPages} onPage={setPage} count={data.totalElements} />
        </>
      )}
    </Card>
  );
}

function AuditTab() {
  const [r, setR] = useState(null);
  const [busy, setBusy] = useState(false);
  const verify = async () => {
    setBusy(true);
    try { setR(await get('/api/admin/audit/verify')); } finally { setBusy(false); }
  };
  return (
    <Card title="Tamper-evident audit log" subtitle="Every event stores the SHA-256 hash of the previous event">
      <p className="max-w-3xl text-sm text-slate-400">
        If anyone edits or deletes a security event directly in the database, the hash chain breaks. Verify the chain before an audit
        or after any suspected database compromise.
      </p>
      <div className="mt-4 flex flex-wrap gap-2">
        <button className="btn-primary" onClick={verify} disabled={busy}><Fingerprint className="h-4 w-4" /> {busy ? 'Verifying…' : 'Verify audit chain'}</button>
        <button className="btn-secondary" onClick={() => downloadFile(api, '/api/admin/events/export?days=30', `accessshield-events-${new Date().toISOString().slice(0, 10)}.csv`)}>
          <Download className="h-4 w-4" /> Export last 30 days (CSV)
        </button>
      </div>
      {r && (
        <div className="mt-4 flex items-center gap-3 rounded-lg border border-navy-700 bg-navy-950/60 p-4">
          {r.valid ? <ShieldCheck className="h-8 w-8 text-emerald-400" /> : <ShieldX className="h-8 w-8 text-red-400" />}
          <div>
            <p className={`font-semibold ${r.valid ? 'text-emerald-300' : 'text-red-300'}`}>{r.valid ? 'Integrity verified' : 'Integrity check FAILED'}</p>
            <p className="text-sm text-slate-400">{r.message}</p>
          </div>
        </div>
      )}
    </Card>
  );
}

export default function ThreatMonitoring() {
  const [tab, setTab] = useState('alerts');
  const tabs = [['alerts', 'Alerts'], ['events', 'Security event log'], ['audit', 'Audit integrity']];
  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Threat Monitoring</h1>
        <p className="page-sub">Investigate alerts, search every security event, and respond.</p>
      </div>
      <div className="flex gap-1 rounded-lg border border-navy-700 bg-navy-900 p-1 sm:w-fit">
        {tabs.map(([k, l]) => (
          <button key={k} onClick={() => setTab(k)} className={`rounded-md px-4 py-2 text-sm font-medium ${tab === k ? 'bg-brand-500 text-white' : 'text-slate-400 hover:text-white'}`}>{l}</button>
        ))}
      </div>
      {tab === 'alerts' && <AlertsTab />}
      {tab === 'events' && <EventsTab />}
      {tab === 'audit' && <AuditTab />}
    </div>
  );
}
