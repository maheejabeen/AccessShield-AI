import { useCallback, useEffect, useState } from 'react';
import { KeyRound, Lock, LogOut, MoreHorizontal, RotateCcw, Search, ShieldOff, Unlock, UserCheck, UserX } from 'lucide-react';
import { get, patch, post } from '../../api/client';
import { useAuth } from '../../context/AuthContext';
import { Card, Empty, Modal, Notice, Spinner, StatusBadge } from '../../components/ui';
import { fmtDate, fmtRelative } from '../../utils/format';

export default function UserManagement() {
  const { user: me } = useAuth();
  const [q, setQ] = useState('');
  const [users, setUsers] = useState(null);
  const [selected, setSelected] = useState(null);
  const [msg, setMsg] = useState(null);
  const [temp, setTemp] = useState(null);

  const load = useCallback(() => get('/api/admin/users' + (q ? `?q=${encodeURIComponent(q)}` : '')).then(setUsers), [q]);
  useEffect(() => {
    const t = setTimeout(() => load().catch(() => {}), 250);
    return () => clearTimeout(t);
  }, [load]);

  const act = async (fn, okText) => {
    setMsg(null);
    try {
      const r = await fn();
      setMsg({ type: 'success', text: okText || r?.message || 'Done.' });
      if (r?.temporaryPassword) setTemp(r);
      await load();
      setSelected(null);
    } catch (e) {
      setMsg({ type: 'error', text: e.message });
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="page-title">User Management</h1>
          <p className="page-sub">Roles, account status, recovery and sessions. Every action is written to the audit log.</p>
        </div>
        <div className="relative w-full sm:w-80">
          <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-slate-500" />
          <input className="input pl-9" placeholder="Search name or email" value={q} onChange={(e) => setQ(e.target.value)} maxLength={100} />
        </div>
      </div>
      {msg && <Notice type={msg.type} onClose={() => setMsg(null)}>{msg.text}</Notice>}
      <Card bodyClass="p-0">
        {!users ? <Spinner /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="table-head">
                <th className="px-4 py-2.5">User</th><th className="px-4 py-2.5">Role</th><th className="px-4 py-2.5">Status</th><th className="px-4 py-2.5">MFA</th>
                <th className="px-4 py-2.5">Risk</th><th className="px-4 py-2.5">Last login</th><th className="px-4 py-2.5" />
              </tr></thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id} className="table-row">
                    <td className="px-4 py-3"><p className="text-slate-200">{u.fullName} {u.id === me.id && <span className="text-xs text-slate-500">(you)</span>}</p><p className="text-xs text-slate-500">{u.email}</p></td>
                    <td className="px-4 py-3"><StatusBadge value={u.role} /></td>
                    <td className="px-4 py-3"><StatusBadge value={u.status} />{u.failedAttempts > 0 && <p className="text-[11px] text-amber-300">{u.failedAttempts} failed attempt(s)</p>}</td>
                    <td className="px-4 py-3">{u.mfaEnabled ? <span className="chip bg-emerald-500/15 text-emerald-300">On</span> : <span className="chip bg-slate-500/20 text-slate-400">Off</span>}</td>
                    <td className="px-4 py-3">
                      <div className="w-20"><div className="h-1.5 overflow-hidden rounded-full bg-navy-700"><div className={`h-full ${u.riskScore >= 40 ? 'bg-red-500' : u.riskScore > 0 ? 'bg-amber-500' : 'bg-emerald-500'}`} style={{ width: `${Math.max(u.riskScore, 3)}%` }} /></div>
                        <p className="mt-0.5 text-[11px] text-slate-400">{u.riskScore}/100</p></div>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">{fmtRelative(u.lastLoginAt)}<p className="font-mono text-slate-500">{u.lastLoginIp}</p></td>
                    <td className="px-4 py-3 text-right"><button className="btn-ghost btn-sm" onClick={() => setSelected(u)} aria-label="Actions"><MoreHorizontal className="h-4 w-4" /></button></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {users.length === 0 && <Empty text="No users found." />}
          </div>
        )}
      </Card>

      <Modal open={!!selected} title={selected?.fullName} onClose={() => setSelected(null)}>
        {selected && (
          <div className="space-y-4">
            <dl className="grid grid-cols-2 gap-2 text-sm">
              <dt className="text-slate-500">Email</dt><dd className="truncate">{selected.email}</dd>
              <dt className="text-slate-500">Department</dt><dd>{selected.department || '—'}</dd>
              <dt className="text-slate-500">Created</dt><dd>{fmtDate(selected.createdAt)}</dd>
              <dt className="text-slate-500">Locked until</dt><dd>{selected.status === 'LOCKED' ? (selected.lockedUntil ? fmtDate(selected.lockedUntil) : 'Admin unlock') : '—'}</dd>
            </dl>
            {selected.id === me.id ? (
              <Notice type="info">You cannot change your own role or status. Ask another administrator.</Notice>
            ) : (
              <div className="grid grid-cols-2 gap-2">
                <button className="btn-secondary btn-sm" onClick={() => act(() => patch(`/api/admin/users/${selected.id}/role`, { role: selected.role === 'ADMIN' ? 'EMPLOYEE' : 'ADMIN' }), 'Role updated.')}>
                  <KeyRound className="h-3.5 w-3.5" /> Make {selected.role === 'ADMIN' ? 'Employee' : 'Admin'}
                </button>
                {selected.status === 'LOCKED'
                  ? <button className="btn-secondary btn-sm" onClick={() => act(() => post(`/api/admin/users/${selected.id}/unlock`), 'Account unlocked.')}><Unlock className="h-3.5 w-3.5" /> Unlock</button>
                  : <button className="btn-secondary btn-sm" onClick={() => act(() => post(`/api/admin/users/${selected.id}/lock`), 'Account locked.')}><Lock className="h-3.5 w-3.5" /> Lock</button>}
                {selected.status === 'SUSPENDED'
                  ? <button className="btn-secondary btn-sm" onClick={() => act(() => post(`/api/admin/users/${selected.id}/activate`), 'Account activated.')}><UserCheck className="h-3.5 w-3.5" /> Activate</button>
                  : <button className="btn-danger btn-sm" onClick={() => act(() => post(`/api/admin/users/${selected.id}/suspend`), 'Account suspended.')}><UserX className="h-3.5 w-3.5" /> Suspend</button>}
                <button className="btn-secondary btn-sm" onClick={() => act(() => post(`/api/admin/users/${selected.id}/revoke-sessions`))}><LogOut className="h-3.5 w-3.5" /> Revoke sessions</button>
              </div>
            )}
            <div className="grid grid-cols-2 gap-2 border-t border-navy-700 pt-4">
              {selected.id !== me.id && (
                <button className="btn-secondary btn-sm" onClick={() => act(() => post(`/api/admin/users/${selected.id}/reset-password`))}><RotateCcw className="h-3.5 w-3.5" /> Reset password</button>
              )}
              {selected.mfaEnabled && (
                <button className="btn-secondary btn-sm" onClick={() => act(() => post(`/api/admin/users/${selected.id}/reset-mfa`), 'MFA reset. The user can set it up again.')}><ShieldOff className="h-3.5 w-3.5" /> Reset MFA</button>
              )}
              {selected.riskScore > 0 && (
                <button className="btn-secondary btn-sm" onClick={() => act(() => post(`/api/admin/users/${selected.id}/reset-risk`), 'Risk score reset.')}>Reset risk score</button>
              )}
            </div>
          </div>
        )}
      </Modal>

      <Modal open={!!temp} title="Temporary password" onClose={() => setTemp(null)}>
        {temp && (
          <div className="space-y-3">
            <Notice type="warning">{temp.message}</Notice>
            <code className="block select-all rounded-lg bg-navy-950 px-4 py-3 text-center font-mono text-lg text-brand-400">{temp.temporaryPassword}</code>
            <p className="text-xs text-slate-400">The user must change it at next sign in. All their sessions were signed out.</p>
          </div>
        )}
      </Modal>
    </div>
  );
}
