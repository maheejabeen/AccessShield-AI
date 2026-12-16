import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Check } from 'lucide-react';
import { get } from '../../api/client';

const FALLBACK = [
  { key: 'FREE_TRIAL', name: 'Free Trial', price: 'Free for 14 days', users: 'Up to 25 users', features: ['Secure authentication + MFA', 'Brute-force & lockout protection', 'Security dashboard', '7-day event history'] },
  { key: 'PROFESSIONAL', name: 'Professional', price: 'Sample: ₹199 / user / month', users: 'Up to 500 users', features: ['Everything in Free Trial', 'Full detection rule engine', 'Phishing & credential protection', 'Attack simulation lab', 'Daily / weekly / monthly reports', '90-day tamper-evident audit log'] },
  { key: 'ENTERPRISE', name: 'Enterprise', price: 'Custom pricing', users: 'Unlimited users', features: ['Everything in Professional', 'SIEM & IAM integrations (roadmap)', 'Custom retention & compliance exports', 'Dedicated onboarding', 'Priority support'] },
];

const faq = [
  ['Is there a free trial?', 'Yes. The free trial includes the core protection features so you can evaluate AccessShield on your own systems.'],
  ['Do you store our users’ passwords?', 'No. Passwords are stored only as BCrypt hashes. Breach checks use a k-anonymity method that never sends the password.'],
  ['Can we run attack tests safely?', 'Yes. The simulation lab only sends test traffic to your own AccessShield deployment, using internal lab accounts.'],
  ['Can it connect to our SIEM?', 'CSV export is available today. Direct SIEM and IAM connectors are on the product roadmap for the Enterprise plan.'],
];

export default function Pricing() {
  const [plans, setPlans] = useState(FALLBACK);
  useEffect(() => {
    get('/api/public/plans').then(setPlans).catch(() => {});
  }, []);

  return (
    <div className="mx-auto max-w-7xl px-5 py-16">
      <div className="mx-auto max-w-2xl text-center">
        <p className="text-xs font-semibold uppercase tracking-[0.2em] text-brand-400">Pricing & subscription</p>
        <h1 className="mt-3 text-4xl font-bold text-white">Plans that grow with your organization</h1>
        <p className="mt-3 text-slate-400">Subscription-based, per organization. Prices shown are sample values for demonstration.</p>
      </div>
      <div className="mt-12 grid gap-5 lg:grid-cols-3">
        {plans.map((p) => {
          const featured = p.key === 'PROFESSIONAL';
          return (
            <div key={p.key} className={`card relative flex flex-col p-6 ${featured ? 'border-brand-500/60 ring-1 ring-brand-500/40' : ''}`}>
              {featured && <span className="chip absolute -top-3 left-6 bg-brand-500 py-1 text-white">Most popular</span>}
              <p className="text-lg font-semibold text-white">{p.name}</p>
              <p className="mt-3 text-2xl font-bold text-white">{p.price}</p>
              <p className="text-sm text-slate-400">{p.users}</p>
              <ul className="mt-6 flex-1 space-y-2.5">
                {p.features.map((f) => (
                  <li key={f} className="flex gap-2 text-sm text-slate-300"><Check className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />{f}</li>
                ))}
              </ul>
              <Link to={p.key === 'ENTERPRISE' ? '/contact' : '/register'} className={`${featured ? 'btn-primary' : 'btn-secondary'} mt-6 w-full`}>
                {p.key === 'ENTERPRISE' ? 'Contact sales' : p.key === 'FREE_TRIAL' ? 'Start free trial' : 'Choose Professional'}
              </Link>
            </div>
          );
        })}
      </div>
      <div className="mx-auto mt-16 max-w-3xl">
        <h2 className="text-xl font-bold text-white">Frequently asked questions</h2>
        <div className="mt-5 space-y-3">
          {faq.map(([q, a]) => (
            <details key={q} className="card group p-4">
              <summary className="cursor-pointer list-none font-medium text-white">{q}</summary>
              <p className="mt-2 text-sm text-slate-400">{a}</p>
            </details>
          ))}
        </div>
      </div>
    </div>
  );
}
