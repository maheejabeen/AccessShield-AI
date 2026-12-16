import { useNavigate } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { Notice } from '../../components/ui';
import { AuthShell } from '../public/Login';
import { ChangePasswordForm } from './UserDashboard';

/** Shown after an administrator reset: the user must set a new password before continuing. */
export default function ChangePasswordPage() {
  const { refresh, logout } = useAuth();
  const navigate = useNavigate();
  return (
    <AuthShell title="Set a new password" subtitle="Your administrator issued a temporary password">
      <div className="mb-4">
        <Notice type="warning">For your security, choose a new password now. You cannot use the console until you do.</Notice>
      </div>
      <ChangePasswordForm forced onDone={async () => { const u = await refresh(); navigate(u.role === 'ADMIN' ? '/app/admin' : '/app', { replace: true }); }} />
      <button className="btn-ghost mt-3 w-full" onClick={async () => { await logout(); navigate('/login'); }}>Sign out</button>
    </AuthShell>
  );
}
