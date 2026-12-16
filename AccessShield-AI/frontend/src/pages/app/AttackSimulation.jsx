import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, FlaskConical, Loader2, Play, ShieldAlert, XCircle } from 'lucide-react';
import { get, post } from '../../api/client';
import { Card, Empty, Notice } from '../../components/ui';
import { fmtDate, pretty } from '../../utils/format';

export default function AttackSimulation() {
  const [scenarios, setScenarios] = useState([]);
  const [running, setRunning] = useState(null);
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [err, setErr] = useState(null);

  const loadHistory = () => get('/api/simulation/history').then(setHistory).catch(() => {});
  useEffect(() => {
    get('/api/simulation/scenarios').then(setScenarios).catch((e) => setErr(e.message));
    loadHistory();
  }, []);

  const run = async (key) => {
    setRunning(key);
    setErr(null);
    setResult(null);
    try {
      setResult(await post('/api/simulation/run', { scenario: key }));
      loadHistory();
    } catch (e) {
      setErr(e.message);
    } finally {
      setRunning(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Attack Simulation Laboratory</h1>
        <p className="page-sub">Safely replay common attacks against this AccessShield deployment and verify that each one is detected or blocked.</p>
      </div>
      <Notice type="info">
        Isolated by design: the lab sends real HTTP requests only to this AccessShield server (localhost), through the full security
        pipeline, using internal lab accounts and reserved test IP addresses (203.0.113.x). It never contacts external systems or real users.
        All results are tagged <strong>SIMULATION</strong> so they can be filtered out of real metrics.
      </Notice>
      {err && <Notice type="error">{err}</Notice>}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        {scenarios.map((s) => (
          <div key={s.key} className={`card flex flex-col p-5 ${s.key === 'FULL_SUITE' ? 'border-brand-500/50' : ''}`}>
            <div className="flex items-center justify-between">
              <span className="chip bg-navy-700 text-slate-300">{s.category}</span>
              <FlaskConical className="h-4 w-4 text-brand-400" />
            </div>
            <p className="mt-3 font-semibold text-white">{s.name}</p>
            <p className="mt-1 flex-1 text-sm text-slate-400">{s.description}</p>
            <button className={`${s.key === 'FULL_SUITE' ? 'btn-primary' : 'btn-secondary'} mt-4`} disabled={!!running} onClick={() => run(s.key)}>
              {running === s.key ? <><Loader2 className="h-4 w-4 animate-spin" /> Running…</> : <><Play className="h-4 w-4" /> Run simulation</>}
            </button>
          </div>
        ))}
      </div>

      {result && (
        <Card title={`Result: ${pretty(result.scenario)}`} subtitle={fmtDate(result.finishedAt)}
          action={<Link to="/app/threats" className="text-xs font-medium text-brand-400 hover:underline">See alerts</Link>}>
          <div className={`mb-4 flex items-center gap-3 rounded-lg border p-4 ${result.passed ? 'border-emerald-500/30 bg-emerald-500/10' : 'border-amber-500/30 bg-amber-500/10'}`}>
            {result.passed ? <CheckCircle2 className="h-7 w-7 text-emerald-400" /> : <ShieldAlert className="h-7 w-7 text-amber-400" />}
            <div>
              <p className="font-semibold text-white">{result.passed ? 'All defences behaved as expected' : 'Some checks need attention'}</p>
              <p className="text-sm text-slate-300">{result.summary}</p>
            </div>
          </div>
          <div className="mb-4 grid grid-cols-3 gap-3 text-center">
            {[['Requests sent', result.requestsSent], ['Events recorded', result.eventsGenerated], ['New alerts', result.alertsGenerated]].map(([l, v]) => (
              <div key={l} className="rounded-lg border border-navy-700 bg-navy-950/50 p-3">
                <p className="text-2xl font-bold text-white">{v}</p><p className="text-xs text-slate-400">{l}</p>
              </div>
            ))}
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="table-head"><th className="px-3 py-2">Check</th><th className="px-3 py-2">Request</th><th className="px-3 py-2">Expected</th><th className="px-3 py-2">Actual</th><th className="px-3 py-2">Result</th></tr></thead>
              <tbody>
                {result.steps.map((s, i) => (
                  <tr key={i} className="table-row align-top">
                    <td className="px-3 py-2 text-slate-200">{s.name}<p className="text-xs text-slate-500">{s.note}</p></td>
                    <td className="max-w-xs break-all px-3 py-2 font-mono text-xs text-slate-400">{s.request}</td>
                    <td className="px-3 py-2 text-xs text-slate-300">{s.expected}</td>
                    <td className="px-3 py-2 font-mono text-slate-200">{s.actualStatus}</td>
                    <td className="px-3 py-2">{s.passed ? <CheckCircle2 className="h-5 w-5 text-emerald-400" /> : <XCircle className="h-5 w-5 text-red-400" />}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <Card title="Simulation history" bodyClass="p-0">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead><tr className="table-head"><th className="px-4 py-2.5">Run</th><th className="px-4 py-2.5">Scenario</th><th className="px-4 py-2.5">Started by</th><th className="px-4 py-2.5">When</th><th className="px-4 py-2.5">Events</th><th className="px-4 py-2.5">Alerts</th><th className="px-4 py-2.5">Result</th></tr></thead>
            <tbody>
              {history.map((h) => (
                <tr key={h.id} className="table-row">
                  <td className="px-4 py-2.5 font-mono text-xs text-slate-500">#{h.id}</td>
                  <td className="px-4 py-2.5 text-slate-200">{pretty(h.scenario)}</td>
                  <td className="px-4 py-2.5 text-xs text-slate-400">{h.startedBy}</td>
                  <td className="px-4 py-2.5 text-xs text-slate-400">{fmtDate(h.startedAt)}</td>
                  <td className="px-4 py-2.5 text-slate-300">{h.eventsGenerated}</td>
                  <td className="px-4 py-2.5 text-slate-300">{h.alertsGenerated}</td>
                  <td className="px-4 py-2.5">{h.passed ? <span className="chip bg-emerald-500/15 text-emerald-300">Passed</span> : <span className="chip bg-amber-500/15 text-amber-300">Attention</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {history.length === 0 && <Empty text="No simulations run yet." />}
        </div>
      </Card>
    </div>
  );
}
