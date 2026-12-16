import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bar, Doughnut, Line } from 'react-chartjs-2';
import {
  Ban, CheckCircle2, LockKeyhole, MonitorSmartphone, ShieldAlert, Siren, TriangleAlert, UserX, Users, XCircle,
} from 'lucide-react';
import { get, qs } from '../../api/client';
import { PALETTE } from '../../components/charts';
import { Card, Empty, SeverityBadge, SimBadge, Spinner, StatCard, Toggle } from '../../components/ui';
import { fmtRelative, pretty, SEVERITY_COLORS } from '../../utils/format';

export default function AdminDashboard() {
  const [days, setDays] = useState(7);
  const [sim, setSim] = useState(true);
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);

  const load = useCallback(() => {
    get('/api/admin/dashboard' + qs({ days, includeSimulated: sim })).then(setD).catch((e) => setError(e.message));
  }, [days, sim]);

  useEffect(() => {
    load();
    const t = setInterval(load, 20000);
    return () => clearInterval(t);
  }, [load]);

  if (error) return <p className="text-red-400">{error}</p>;
  if (!d) return <Spinner />;

  const trend = {
    labels: d.loginTrend.map((p) => p.label),
    datasets: [
      { label: 'Successful logins', data: d.loginTrend.map((p) => p.success), borderColor: PALETTE.success, backgroundColor: 'rgba(52,211,153,0.12)', fill: true, tension: 0.35 },
      { label: 'Failed logins', data: d.loginTrend.map((p) => p.failed), borderColor: PALETTE.failed, tension: 0.35 },
      { label: 'Blocked requests', data: d.loginTrend.map((p) => p.blocked), borderColor: PALETTE.blocked, tension: 0.35 },
    ],
  };
  const sevKeys = Object.keys(d.alertSeverityDistribution);
  const sevTotal = Object.values(d.alertSeverityDistribution).reduce((a, b) => a + b, 0);
  const severity = {
    labels: sevKeys,
    datasets: [{ data: Object.values(d.alertSeverityDistribution), backgroundColor: sevKeys.map((k) => SEVERITY_COLORS[k]), borderColor: '#0a1428', borderWidth: 3 }],
  };
  const types = {
    labels: d.eventTypeBreakdown.map((x) => pretty(x.name)),
    datasets: [{ label: 'Events', data: d.eventTypeBreakdown.map((x) => x.count), backgroundColor: PALETTE.blue, borderRadius: 4 }],
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="page-title">Security Operations Dashboard</h1>
          <p className="page-sub">Live overview of access activity and threats. Auto-refreshes every 20 seconds.</p>
        </div>
        <div className="flex items-center gap-4">
          <label className="flex items-center gap-2 text-sm text-slate-400">
            <Toggle checked={sim} onChange={setSim} label="Include simulated events" /> Include simulations
          </label>
          <select className="input w-auto" value={days} onChange={(e) => setDays(Number(e.target.value))}>
            <option value={1}>Last 24 hours</option>
            <option value={7}>Last 7 days</option>
            <option value={30}>Last 30 days</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <StatCard label="Registered users" value={d.totalUsers} icon={Users} tone="blue" hint={`${d.lockedUsers} locked · ${d.suspendedUsers} suspended`} />
        <StatCard label="Successful logins" value={d.successfulLogins} icon={CheckCircle2} tone="green" />
        <StatCard label="Failed logins" value={d.failedLogins} icon={XCircle} tone="amber" />
        <StatCard label="Suspicious activities" value={d.suspiciousActivities} icon={TriangleAlert} tone="orange" />
        <StatCard label="Blocked attempts" value={d.blockedAttempts} icon={Ban} tone="red" />
        <StatCard label="Active sessions" value={d.activeSessions} icon={MonitorSmartphone} tone="cyan" />
        <StatCard label="Open alerts" value={d.openAlerts} icon={Siren} tone="red" />
        <StatCard label="High-risk accounts" value={d.highRiskAccounts} icon={UserX} tone="violet" hint="Risk score ≥ 40" />
        <StatCard label="Locked accounts" value={d.lockedUsers} icon={LockKeyhole} tone="amber" />
        <StatCard label="Critical alerts" value={d.alertSeverityDistribution.CRITICAL} icon={ShieldAlert} tone="red" hint={`in last ${d.rangeDays} day(s)`} />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="Authentication activity" subtitle={`Per day, last ${d.rangeDays} day(s)`} className="xl:col-span-2">
          <div className="h-72"><Line data={trend} options={{ interaction: { mode: 'index', intersect: false }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }} /></div>
        </Card>
        <Card title="Threat severity distribution" subtitle="Alerts raised in this period">
          <div className="relative h-72">
            {sevTotal === 0 ? <Empty text="No alerts in this period." /> : <Doughnut data={severity} options={{ cutout: '68%', plugins: { legend: { position: 'bottom' } } }} />}
          </div>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="Recent security incidents" className="xl:col-span-2" bodyClass="p-0"
          action={<Link to="/app/threats" className="text-xs font-medium text-brand-400 hover:underline">View all</Link>}>
          <ul className="divide-y divide-navy-800">
            {d.recentIncidents.length === 0 && <Empty text="No incidents. Run the Attack Simulation lab to see detection in action." />}
            {d.recentIncidents.map((a) => (
              <li key={a.id}>
                <Link to={`/app/threats?alert=${a.id}`} className="flex items-center gap-3 px-5 py-3 hover:bg-navy-800/40">
                  <SeverityBadge severity={a.severity} />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm text-slate-200">{a.title}</p>
                    <p className="text-xs text-slate-500">{pretty(a.status)} · {a.occurrences} occurrence(s) · {fmtRelative(a.lastSeenAt)}</p>
                  </div>
                  {a.simulated && <SimBadge />}
                </Link>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="High-risk accounts" bodyClass="p-0"
          action={<Link to="/app/users" className="text-xs font-medium text-brand-400 hover:underline">Manage</Link>}>
          <ul className="divide-y divide-navy-800">
            {d.highRiskAccountList.length === 0 && <Empty text="No high-risk accounts." />}
            {d.highRiskAccountList.map((u) => (
              <li key={u.id} className="flex items-center gap-3 px-5 py-3">
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm text-slate-200">{u.fullName}</p>
                  <p className="truncate text-xs text-slate-500">{u.email}</p>
                </div>
                <div className="w-24">
                  <div className="h-1.5 overflow-hidden rounded-full bg-navy-700"><div className="h-full bg-red-500" style={{ width: `${u.riskScore}%` }} /></div>
                  <p className="mt-0.5 text-right text-xs text-red-300">{u.riskScore}/100</p>
                </div>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="Events by type" className="xl:col-span-2">
          <div className="h-72"><Bar data={types} options={{ indexAxis: 'y', plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true, ticks: { precision: 0 } } } }} /></div>
        </Card>
        <Card title="Top blocked source IPs" bodyClass="p-0">
          <ul className="divide-y divide-navy-800">
            {d.topSourceIps.length === 0 && <Empty text="No blocked traffic." />}
            {d.topSourceIps.map((x) => (
              <li key={x.name} className="flex items-center justify-between px-5 py-2.5">
                <span className="font-mono text-sm text-slate-200">{x.name}</span>
                <span className="chip bg-red-500/15 text-red-300">{x.count} blocked</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}
