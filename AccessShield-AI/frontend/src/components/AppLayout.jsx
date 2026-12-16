import { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity, BarChart3, FlaskConical, KeyRound, LayoutDashboard, LogOut, Menu, ScanSearch, Settings, ShieldCheck, ShieldHalf, Users, X,
} from 'lucide-react';
import Logo from './Logo';
import NotificationPanel from './NotificationPanel';
import { useAuth } from '../context/AuthContext';

const userNav = [
  { to: '/app', label: 'My Security', icon: ShieldCheck, end: true },
  { to: '/app/protection', label: 'Phishing & Credentials', icon: ScanSearch },
];
const adminNav = [
  { to: '/app/admin', label: 'Admin Dashboard', icon: LayoutDashboard },
  { to: '/app/threats', label: 'Threat Monitoring', icon: Activity },
  { to: '/app/simulation', label: 'Attack Simulation', icon: FlaskConical },
  { to: '/app/reports', label: 'Security Reports', icon: BarChart3 },
  { to: '/app/users', label: 'User Management', icon: Users },
  { to: '/app/access', label: 'Access Control', icon: KeyRound },
  { to: '/app/settings', label: 'Security Settings', icon: Settings },
];

function NavItems({ items, onClick }) {
  return items.map(({ to, label, icon: Icon, end }) => (
    <NavLink
      key={to}
      to={to}
      end={end}
      onClick={onClick}
      className={({ isActive }) =>
        `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${
          isActive ? 'bg-brand-500/15 text-white ring-1 ring-brand-500/30' : 'text-slate-400 hover:bg-navy-800 hover:text-white'
        }`
      }
    >
      <Icon className="h-4 w-4" />
      {label}
    </NavLink>
  ));
}

export default function AppLayout() {
  const { user, isAdmin, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const navigate = useNavigate();

  const sidebar = (
    <div className="flex h-full flex-col">
      <div className="flex h-16 items-center px-5">
        <Logo to="/app" />
      </div>
      <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-4">
        <div className="space-y-1">
          <p className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-500">Workspace</p>
          <NavItems items={userNav} onClick={() => setOpen(false)} />
        </div>
        {isAdmin && (
          <div className="space-y-1">
            <p className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-500">Security Operations</p>
            <NavItems items={adminNav} onClick={() => setOpen(false)} />
          </div>
        )}
      </nav>
      <div className="border-t border-navy-800 p-3">
        <div className="flex items-center gap-3 rounded-lg px-2 py-2">
          <div className="grid h-9 w-9 place-items-center rounded-full bg-brand-500/20 text-sm font-bold text-brand-400">
            {user?.fullName?.[0] || '?'}
          </div>
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-medium text-white">{user?.fullName}</p>
            <p className="truncate text-xs text-slate-500">{user?.role === 'ADMIN' ? 'Administrator' : 'Employee'}</p>
          </div>
          <button
            onClick={async () => {
              await logout();
              navigate('/login');
            }}
            className="rounded-md p-2 text-slate-400 hover:bg-navy-800 hover:text-white"
            aria-label="Sign out"
            title="Sign out"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-navy-950">
      <aside className="fixed inset-y-0 left-0 z-40 hidden w-64 border-r border-navy-800 bg-navy-900 lg:block">{sidebar}</aside>
      {open && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-64 border-r border-navy-800 bg-navy-900">{sidebar}</aside>
        </div>
      )}
      <div className="lg:pl-64">
        <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-navy-800 bg-navy-950/85 px-4 backdrop-blur sm:px-6">
          <button className="text-slate-300 lg:hidden" onClick={() => setOpen(true)} aria-label="Open menu">
            {open ? <X /> : <Menu />}
          </button>
          <div className="hidden items-center gap-2 text-xs text-slate-400 sm:flex">
            <ShieldHalf className="h-4 w-4 text-emerald-400" />
            <span>Protection active</span>
            <span className="text-slate-600">•</span>
            <span>{user?.organization || 'Organization'}</span>
          </div>
          <div className="ml-auto flex items-center gap-2">{isAdmin && <NotificationPanel />}</div>
        </header>
        <main className="mx-auto max-w-[1400px] p-4 sm:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
