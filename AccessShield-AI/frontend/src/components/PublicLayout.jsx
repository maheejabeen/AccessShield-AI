import { useState } from 'react';
import { Link, NavLink, Outlet } from 'react-router-dom';
import { Menu, X } from 'lucide-react';
import Logo from './Logo';
import { useAuth } from '../context/AuthContext';

const links = [
  { to: '/', label: 'Product', end: true },
  { to: '/pricing', label: 'Pricing' },
  { to: '/about', label: 'About' },
  { to: '/contact', label: 'Contact & Support' },
];

export default function PublicLayout() {
  const { user } = useAuth();
  const [open, setOpen] = useState(false);
  return (
    <div className="min-h-screen bg-navy-950">
      <header className="sticky top-0 z-40 border-b border-navy-800 bg-navy-950/85 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-5">
          <Logo />
          <nav className="hidden items-center gap-1 md:flex">
            {links.map((l) => (
              <NavLink
                key={l.to}
                to={l.to}
                end={l.end}
                className={({ isActive }) => `rounded-md px-3 py-2 text-sm font-medium ${isActive ? 'text-white' : 'text-slate-400 hover:text-white'}`}
              >
                {l.label}
              </NavLink>
            ))}
          </nav>
          <div className="hidden items-center gap-2 md:flex">
            {user ? (
              <Link to="/app" className="btn-primary">Open console</Link>
            ) : (
              <>
                <Link to="/login" className="btn-ghost">Sign in</Link>
                <Link to="/register" className="btn-primary">Start free trial</Link>
              </>
            )}
          </div>
          <button className="text-slate-300 md:hidden" onClick={() => setOpen(!open)} aria-label="Menu">
            {open ? <X /> : <Menu />}
          </button>
        </div>
        {open && (
          <div className="border-t border-navy-800 px-5 py-3 md:hidden">
            {links.map((l) => (
              <Link key={l.to} to={l.to} onClick={() => setOpen(false)} className="block py-2 text-slate-300">{l.label}</Link>
            ))}
            <Link to={user ? '/app' : '/login'} onClick={() => setOpen(false)} className="btn-primary mt-2 w-full">
              {user ? 'Open console' : 'Sign in'}
            </Link>
          </div>
        )}
      </header>
      <main>
        <Outlet />
      </main>
      <footer className="border-t border-navy-800 bg-navy-950">
        <div className="mx-auto grid max-w-7xl gap-8 px-5 py-10 md:grid-cols-4">
          <div className="md:col-span-2">
            <Logo />
            <p className="mt-3 max-w-sm text-sm text-slate-400">
              Protect Every Access. Detect Every Threat. Secure Every Connection.
            </p>
          </div>
          <div>
            <p className="text-sm font-semibold text-white">Product</p>
            <ul className="mt-3 space-y-2 text-sm text-slate-400">
              <li><Link to="/pricing" className="hover:text-white">Pricing</Link></li>
              <li><Link to="/register" className="hover:text-white">Free trial</Link></li>
              <li><Link to="/login" className="hover:text-white">Console sign in</Link></li>
            </ul>
          </div>
          <div>
            <p className="text-sm font-semibold text-white">Company</p>
            <ul className="mt-3 space-y-2 text-sm text-slate-400">
              <li><Link to="/about" className="hover:text-white">About AccessShield</Link></li>
              <li><Link to="/contact" className="hover:text-white">Contact & Support</Link></li>
            </ul>
          </div>
        </div>
        <p className="border-t border-navy-800 py-4 text-center text-xs text-slate-500">
          © {new Date().getFullYear()} AccessShield AI. All rights reserved.
        </p>
      </footer>
    </div>
  );
}
