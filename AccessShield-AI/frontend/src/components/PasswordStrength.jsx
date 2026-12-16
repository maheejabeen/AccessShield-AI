// Client-side strength meter mirroring the backend PasswordPolicy (backend still enforces it).
export function passwordChecks(pw, email = '', name = '') {
  const lower = pw.toLowerCase();
  const local = email.includes('@') ? email.split('@')[0].toLowerCase() : '';
  return [
    { ok: pw.length >= 10, text: 'At least 10 characters' },
    { ok: /[A-Z]/.test(pw) && /[a-z]/.test(pw), text: 'Upper and lower case letters' },
    { ok: /\d/.test(pw), text: 'A number' },
    { ok: /[^A-Za-z0-9]/.test(pw), text: 'A special character' },
    {
      ok: !(local.length >= 4 && lower.includes(local)) && !name.toLowerCase().split(/\s+/).some((p) => p.length >= 4 && lower.includes(p)),
      text: 'Does not contain your name or email',
    },
  ];
}

export default function PasswordStrength({ password, email, name }) {
  if (!password) return null;
  const checks = passwordChecks(password, email, name);
  const passed = checks.filter((c) => c.ok).length + (password.length >= 14 ? 1 : 0);
  const pct = Math.min(100, (passed / 6) * 100);
  const color = pct < 50 ? 'bg-red-500' : pct < 84 ? 'bg-amber-500' : 'bg-emerald-500';
  const word = pct < 50 ? 'Weak' : pct < 84 ? 'Fair' : 'Strong';
  return (
    <div className="mt-2 space-y-2">
      <div className="flex items-center gap-2">
        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-navy-700">
          <div className={`h-full ${color} transition-all`} style={{ width: `${pct}%` }} />
        </div>
        <span className="w-14 text-right text-xs text-slate-400">{word}</span>
      </div>
      <ul className="grid grid-cols-1 gap-1 sm:grid-cols-2">
        {checks.map((c) => (
          <li key={c.text} className={`text-xs ${c.ok ? 'text-emerald-400' : 'text-slate-500'}`}>
            {c.ok ? '✓' : '○'} {c.text}
          </li>
        ))}
      </ul>
    </div>
  );
}
