import { Link } from 'react-router-dom';

export function ShieldMark({ className = 'h-8 w-8' }) {
  return (
    <svg viewBox="0 0 64 64" className={className} aria-hidden="true">
      <defs>
        <linearGradient id="asg" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#5aa2ff" />
          <stop offset="1" stopColor="#1f6fe0" />
        </linearGradient>
      </defs>
      <path d="M32 4 8 13v17c0 15 10.3 26.4 24 30 13.7-3.6 24-15 24-30V13L32 4z" fill="url(#asg)" />
      <path d="m22 32 7 7 14-15" fill="none" stroke="#fff" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export default function Logo({ to = '/', compact = false }) {
  return (
    <Link to={to} className="flex items-center gap-2.5">
      <ShieldMark />
      {!compact && (
        <span className="text-lg font-bold tracking-tight text-white">
          AccessShield <span className="text-brand-400">AI</span>
        </span>
      )}
    </Link>
  );
}
