import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bell } from 'lucide-react';
import { get, qs } from '../api/client';
import { fmtRelative } from '../utils/format';
import { SeverityBadge } from './ui';

// Polls new alerts every 15 seconds and shows them in a dropdown (near real-time).
export default function NotificationPanel() {
  const [open, setOpen] = useState(false);
  const [alerts, setAlerts] = useState([]);
  const [openCount, setOpenCount] = useState(0);
  const [unseen, setUnseen] = useState(0);
  const lastSeen = useRef(Number(sessionStorage.getItem('as_alerts_seen') || 0));
  const ref = useRef(null);

  useEffect(() => {
    let alive = true;
    const load = () =>
      get('/api/admin/alerts/recent' + qs({ sinceEpochMs: Date.now() - 24 * 3600 * 1000 }))
        .then((d) => {
          if (!alive) return;
          setAlerts(d.alerts);
          setOpenCount(d.openCount);
          setUnseen(d.alerts.filter((a) => new Date(a.lastSeenAt).getTime() > lastSeen.current).length);
        })
        .catch(() => {});
    load();
    const t = setInterval(load, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  useEffect(() => {
    const close = (e) => ref.current && !ref.current.contains(e.target) && setOpen(false);
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, []);

  const toggle = () => {
    setOpen(!open);
    if (!open) {
      lastSeen.current = Date.now();
      sessionStorage.setItem('as_alerts_seen', String(lastSeen.current));
      setUnseen(0);
    }
  };

  return (
    <div className="relative" ref={ref}>
      <button onClick={toggle} className="relative rounded-lg p-2 text-slate-300 hover:bg-navy-800" aria-label="Notifications">
        <Bell className="h-5 w-5" />
        {unseen > 0 && (
          <span className="absolute -right-0.5 -top-0.5 grid h-5 min-w-5 place-items-center rounded-full bg-red-500 px-1 text-[10px] font-bold text-white">
            {unseen > 9 ? '9+' : unseen}
          </span>
        )}
      </button>
      {open && (
        <div className="card absolute right-0 z-50 mt-2 w-96 max-w-[calc(100vw-2rem)] overflow-hidden">
          <div className="flex items-center justify-between border-b border-navy-700 px-4 py-3">
            <p className="text-sm font-semibold text-white">Security alerts (24h)</p>
            <span className="text-xs text-slate-400">{openCount} open</span>
          </div>
          <ul className="max-h-96 divide-y divide-navy-800 overflow-y-auto">
            {alerts.length === 0 && <li className="px-4 py-6 text-center text-sm text-slate-500">No alerts in the last 24 hours.</li>}
            {alerts.map((a) => (
              <li key={a.id}>
                <Link to={`/app/threats?alert=${a.id}`} onClick={() => setOpen(false)} className="block px-4 py-3 hover:bg-navy-800/60">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={a.severity} />
                    {a.simulated && <span className="text-[10px] font-semibold text-fuchsia-300">SIM</span>}
                    <span className="ml-auto text-[11px] text-slate-500">{fmtRelative(a.lastSeenAt)}</span>
                  </div>
                  <p className="mt-1 line-clamp-2 text-sm text-slate-200">{a.title}</p>
                  {a.occurrences > 1 && <p className="text-[11px] text-slate-500">{a.occurrences} occurrences</p>}
                </Link>
              </li>
            ))}
          </ul>
          <Link to="/app/threats" onClick={() => setOpen(false)} className="block border-t border-navy-700 py-2.5 text-center text-sm font-medium text-brand-400 hover:bg-navy-800/60">
            Open Threat Monitoring
          </Link>
        </div>
      )}
    </div>
  );
}
