import { useCallback, useEffect, useState } from 'react';
import { Check, LogOut, Minus } from 'lucide-react';
import { del, get } from '../../api/client';
import { Card, Empty, Notice, SimBadge, Spinner, StatusBadge } from '../../components/ui';
import { fmtRelative } from '../../utils/format';

export default function AccessControl() {
  const [matrix, setMatrix] = useState(null);
  const [sessions, setSessions] = useState(null);
  const [msg, setMsg] = useState(null);

  const loadSessions = useCallback(() => get('/api/admin/sessions').then(setSessions), []);
  useEffect(() => {
    get('/api/admin/access/matrix').then(setMatrix).catch(() => {});
    loadSessions().catch(() => {});
  }, [loadSessions]);

  const revoke = async (s) => {
    try {
      await del(`/api/admin/sessions/${s.id}`);
      setMsg({ type: 'success', text: `Session of ${s.userEmail} revoked. Their token stops working immediately.` });
      loadSessions();
    } catch (e) {
      setMsg({ type: 'error', text: e.message });
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Access Control</h1>
        <p className="page-sub">Role-based permissions and live session control (least privilege).</p>
      </div>
      <Card title="Role permission matrix" subtitle="Enforced on the server for every request. Denied attempts are logged as privilege escalation." bodyClass="p-0">
        {!matrix ? <Spinner /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="table-head"><th className="px-5 py-2.5">Resource</th><th className="px-5 py-2.5">API path</th><th className="px-5 py-2.5 text-center">Employee</th><th className="px-5 py-2.5 text-center">Admin</th></tr></thead>
              <tbody>
                {matrix.map((r) => (
                  <tr key={r.resource} className="table-row">
                    <td className="px-5 py-2.5 text-slate-200">{r.resource}</td>
                    <td className="px-5 py-2.5 font-mono text-xs text-slate-400">{r.path}</td>
                    <td className="px-5 py-2.5">{r.EMPLOYEE ? <Check className="mx-auto h-4 w-4 text-emerald-400" /> : <Minus className="mx-auto h-4 w-4 text-red-400" />}</td>
                    <td className="px-5 py-2.5">{r.ADMIN ? <Check className="mx-auto h-4 w-4 text-emerald-400" /> : <Minus className="mx-auto h-4 w-4 text-red-400" />}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {msg && <Notice type={msg.type} onClose={() => setMsg(null)}>{msg.text}</Notice>}
      <Card title="Active sessions" subtitle="Revoke any session instantly, e.g. a suspected stolen token" bodyClass="p-0">
        {!sessions ? <Spinner /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="table-head"><th className="px-5 py-2.5">User</th><th className="px-5 py-2.5">Role</th><th className="px-5 py-2.5">Device</th><th className="px-5 py-2.5">IP</th><th className="px-5 py-2.5">Started</th><th className="px-5 py-2.5">Last seen</th><th className="px-5 py-2.5" /></tr></thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={s.id} className="table-row">
                    <td className="px-5 py-2.5"><p className="text-slate-200">{s.userName}</p><p className="text-xs text-slate-500">{s.userEmail}</p></td>
                    <td className="px-5 py-2.5"><StatusBadge value={s.role} /></td>
                    <td className="px-5 py-2.5 text-slate-300">{s.device} {s.simulated && <SimBadge />}</td>
                    <td className="px-5 py-2.5 font-mono text-xs text-slate-400">{s.ipAddress}</td>
                    <td className="px-5 py-2.5 text-xs text-slate-400">{fmtRelative(s.createdAt)}</td>
                    <td className="px-5 py-2.5 text-xs text-slate-400">{fmtRelative(s.lastSeenAt)}</td>
                    <td className="px-5 py-2.5 text-right">
                      {s.current ? <span className="text-xs text-emerald-300">This session</span>
                        : <button className="btn-ghost btn-sm text-red-300" onClick={() => revoke(s)}><LogOut className="h-3.5 w-3.5" /> Revoke</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {sessions.length === 0 && <Empty text="No active sessions." />}
          </div>
        )}
      </Card>
    </div>
  );
}
