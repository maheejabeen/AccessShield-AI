import { useEffect, useState } from 'react';
import { Bar } from 'react-chartjs-2';
import { Download, Lightbulb, Printer } from 'lucide-react';
import { api, get, qs } from '../../api/client';
import { PALETTE } from '../../components/charts';
import { Card, Empty, Spinner, StatCard, Toggle } from '../../components/ui';
import { downloadFile, fmtDate, pretty } from '../../utils/format';
import { Ban, CheckCircle2, Lock, Radar, ShieldCheck, XCircle } from 'lucide-react';

function CountTable({ rows, mono = false, empty }) {
  if (!rows.length) return <Empty text={empty} />;
  const max = Math.max(...rows.map((r) => r.count));
  return (
    <ul className="space-y-2">
      {rows.map((r) => (
        <li key={r.name} className="text-sm">
          <div className="flex justify-between gap-2">
            <span className={`truncate text-slate-300 ${mono ? 'font-mono text-xs' : ''}`}>{mono ? r.name : pretty(r.name)}</span>
            <span className="tabular-nums text-slate-400">{r.count}</span>
          </div>
          <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-navy-700"><div className="h-full bg-brand-500" style={{ width: `${(r.count / max) * 100}%` }} /></div>
        </li>
      ))}
    </ul>
  );
}

export default function SecurityReports() {
  const [period, setPeriod] = useState('WEEKLY');
  const [sim, setSim] = useState(false);
  const [r, setR] = useState(null);

  useEffect(() => {
    setR(null);
    get('/api/admin/reports' + qs({ period, includeSimulated: sim })).then(setR).catch(() => {});
  }, [period, sim]);

  const chart = r && {
    labels: r.trend.map((p) => p.label),
    datasets: [
      { label: 'Successful', data: r.trend.map((p) => p.success), backgroundColor: PALETTE.success, borderRadius: 3 },
      { label: 'Failed', data: r.trend.map((p) => p.failed), backgroundColor: PALETTE.failed, borderRadius: 3 },
      { label: 'Blocked', data: r.trend.map((p) => p.blocked), backgroundColor: PALETTE.blocked, borderRadius: 3 },
    ],
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="page-title">Security Reports</h1>
          <p className="page-sub">Daily, weekly and monthly summaries for management and auditors.</p>
        </div>
        <div className="flex flex-wrap items-center gap-3 print:hidden">
          <label className="flex items-center gap-2 text-sm text-slate-400"><Toggle checked={sim} onChange={setSim} label="Include simulations" /> Include simulations</label>
          <div className="flex rounded-lg border border-navy-700 bg-navy-900 p-1">
            {['DAILY', 'WEEKLY', 'MONTHLY'].map((p) => (
              <button key={p} onClick={() => setPeriod(p)} className={`rounded-md px-3 py-1.5 text-sm font-medium ${period === p ? 'bg-brand-500 text-white' : 'text-slate-400 hover:text-white'}`}>{pretty(p)}</button>
            ))}
          </div>
          <button className="btn-secondary" onClick={() => window.print()}><Printer className="h-4 w-4" /> Print / PDF</button>
          <button className="btn-secondary" onClick={() => downloadFile(api, `/api/admin/events/export?days=${period === 'DAILY' ? 1 : period === 'WEEKLY' ? 7 : 30}&includeSimulated=${sim}`, `accessshield-${period.toLowerCase()}-events.csv`)}>
            <Download className="h-4 w-4" /> CSV
          </button>
        </div>
      </div>
      {!r ? <Spinner /> : (
        <>
          <p className="text-sm text-slate-400">Reporting period: <span className="text-slate-200">{fmtDate(r.from)}</span> to <span className="text-slate-200">{fmtDate(r.to)}</span> · {r.totalEvents} events analysed</p>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-6">
            <StatCard label="Successful logins" value={r.summary.successfulLogins} icon={CheckCircle2} tone="green" />
            <StatCard label="Failed logins" value={r.summary.failedLogins} icon={XCircle} tone="amber" hint={`${r.summary.loginFailureRate}% failure rate`} />
            <StatCard label="Blocked requests" value={r.summary.blockedRequests} icon={Ban} tone="red" />
            <StatCard label="Detections" value={r.summary.detections} icon={Radar} tone="orange" />
            <StatCard label="Accounts locked" value={r.summary.accountsLocked} icon={Lock} tone="violet" />
            <StatCard label="MFA adoption" value={`${r.summary.mfaAdoptionPercent}%`} icon={ShieldCheck} tone="cyan" />
          </div>
          <div className="grid gap-4 xl:grid-cols-3">
            <Card title="Activity trend" className="xl:col-span-2">
              <div className="h-72"><Bar data={chart} options={{ scales: { x: { stacked: true }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } } }} /></div>
            </Card>
            <Card title="Alerts">
              <div className="grid grid-cols-2 gap-3 text-center">
                <div className="rounded-lg border border-navy-700 bg-navy-950/50 p-4"><p className="text-3xl font-bold text-white">{r.summary.alertsRaised}</p><p className="text-xs text-slate-400">Raised</p></div>
                <div className="rounded-lg border border-navy-700 bg-navy-950/50 p-4"><p className="text-3xl font-bold text-emerald-300">{r.summary.alertsResolved}</p><p className="text-xs text-slate-400">Resolved</p></div>
              </div>
              <p className="label mt-5">By severity (events)</p>
              <CountTable rows={r.bySeverity} empty="No events." />
            </Card>
          </div>
          <div className="grid gap-4 lg:grid-cols-3">
            <Card title="Most targeted accounts"><CountTable rows={r.topTargetedAccounts} mono empty="No targeted accounts." /></Card>
            <Card title="Top blocked sources"><CountTable rows={r.topBlockedSources} mono empty="No blocked sources." /></Card>
            <Card title="Events by type"><div className="max-h-72 overflow-y-auto pr-1"><CountTable rows={r.byEventType} empty="No events." /></div></Card>
          </div>
          <Card title="Recommendations">
            <ul className="space-y-2.5">
              {r.recommendations.map((t) => (
                <li key={t} className="flex gap-2.5 text-sm text-slate-300"><Lightbulb className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />{t}</li>
              ))}
            </ul>
          </Card>
        </>
      )}
    </div>
  );
}
