import { AlertTriangle, CheckCircle2, Info, Loader2, X, XCircle } from 'lucide-react';
import { pretty } from '../utils/format';

export function Card({ title, subtitle, action, children, className = '', bodyClass = 'p-5' }) {
  return (
    <section className={`card ${className}`}>
      {(title || action) && (
        <header className="flex items-start justify-between gap-3 border-b border-navy-700/70 px-5 py-3.5">
          <div>
            <h3 className="text-sm font-semibold text-white">{title}</h3>
            {subtitle && <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>}
          </div>
          {action}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  );
}

export function StatCard({ label, value, icon: Icon, tone = 'blue', hint }) {
  const tones = {
    blue: 'text-brand-400 bg-brand-500/10 ring-brand-500/20',
    green: 'text-emerald-400 bg-emerald-500/10 ring-emerald-500/20',
    red: 'text-red-400 bg-red-500/10 ring-red-500/20',
    amber: 'text-amber-400 bg-amber-500/10 ring-amber-500/20',
    orange: 'text-orange-400 bg-orange-500/10 ring-orange-500/20',
    violet: 'text-violet-400 bg-violet-500/10 ring-violet-500/20',
    cyan: 'text-cyan-400 bg-cyan-500/10 ring-cyan-500/20',
  };
  return (
    <div className="card flex items-center gap-4 p-4">
      {Icon && (
        <div className={`grid h-11 w-11 shrink-0 place-items-center rounded-lg ring-1 ${tones[tone]}`}>
          <Icon className="h-5 w-5" />
        </div>
      )}
      <div className="min-w-0">
        <p className="truncate text-xs font-medium text-slate-400">{label}</p>
        <p className="text-2xl font-bold tabular-nums text-white">{value ?? '—'}</p>
        {hint && <p className="truncate text-[11px] text-slate-500">{hint}</p>}
      </div>
    </div>
  );
}

const SEV = {
  LOW: 'bg-sky-500/15 text-sky-300 ring-1 ring-sky-500/30',
  MEDIUM: 'bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30',
  HIGH: 'bg-orange-500/15 text-orange-300 ring-1 ring-orange-500/30',
  CRITICAL: 'bg-red-500/20 text-red-300 ring-1 ring-red-500/40',
};
export function SeverityBadge({ severity }) {
  return <span className={`chip ${SEV[severity] || SEV.LOW}`}>{severity}</span>;
}

const STATUS = {
  ACTIVE: 'bg-emerald-500/15 text-emerald-300',
  LOCKED: 'bg-amber-500/15 text-amber-300',
  SUSPENDED: 'bg-red-500/15 text-red-300',
  OPEN: 'bg-red-500/15 text-red-300',
  ACKNOWLEDGED: 'bg-amber-500/15 text-amber-300',
  RESOLVED: 'bg-emerald-500/15 text-emerald-300',
  SUCCESS: 'bg-emerald-500/15 text-emerald-300',
  BLOCKED: 'bg-red-500/15 text-red-300',
  DETECTED: 'bg-orange-500/15 text-orange-300',
  ALLOWED: 'bg-sky-500/15 text-sky-300',
  INFO: 'bg-slate-500/20 text-slate-300',
  ADMIN: 'bg-violet-500/15 text-violet-300',
  EMPLOYEE: 'bg-slate-500/20 text-slate-300',
};
export function StatusBadge({ value }) {
  return <span className={`chip ${STATUS[value] || STATUS.INFO}`}>{pretty(value)}</span>;
}

export function SimBadge() {
  return <span className="chip bg-fuchsia-500/15 text-fuchsia-300 ring-1 ring-fuchsia-500/30">SIMULATION</span>;
}

export function Spinner({ label = 'Loading…' }) {
  return (
    <div className="flex items-center justify-center gap-2 py-10 text-sm text-slate-400">
      <Loader2 className="h-4 w-4 animate-spin" /> {label}
    </div>
  );
}

export function Empty({ text = 'Nothing to show yet.' }) {
  return <p className="py-8 text-center text-sm text-slate-500">{text}</p>;
}

export function Notice({ type = 'info', children, onClose }) {
  const map = {
    info: ['border-brand-500/30 bg-brand-500/10 text-blue-100', Info],
    success: ['border-emerald-500/30 bg-emerald-500/10 text-emerald-100', CheckCircle2],
    warning: ['border-amber-500/30 bg-amber-500/10 text-amber-100', AlertTriangle],
    error: ['border-red-500/30 bg-red-500/10 text-red-100', XCircle],
  };
  const [cls, Icon] = map[type];
  return (
    <div className={`flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-sm ${cls}`} role={type === 'error' ? 'alert' : 'status'}>
      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="flex-1">{children}</div>
      {onClose && (
        <button onClick={onClose} className="opacity-70 hover:opacity-100" aria-label="Close">
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}

export function Modal({ open, title, onClose, children, width = 'max-w-lg' }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm" onMouseDown={onClose}>
      <div className={`card w-full ${width} max-h-[90vh] overflow-y-auto`} onMouseDown={(e) => e.stopPropagation()} role="dialog" aria-modal="true">
        <div className="flex items-center justify-between border-b border-navy-700 px-5 py-3.5">
          <h3 className="font-semibold text-white">{title}</h3>
          <button onClick={onClose} className="text-slate-400 hover:text-white" aria-label="Close">
            <X className="h-5 w-5" />
          </button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}

export function Field({ label, children, hint }) {
  return (
    <label className="block">
      <span className="label">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-slate-500">{hint}</span>}
    </label>
  );
}

export function Toggle({ checked, onChange, label }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={`relative h-6 w-11 rounded-full transition ${checked ? 'bg-brand-500' : 'bg-navy-600'}`}
    >
      <span className={`absolute top-0.5 h-5 w-5 rounded-full bg-white transition ${checked ? 'left-[22px]' : 'left-0.5'}`} />
    </button>
  );
}
