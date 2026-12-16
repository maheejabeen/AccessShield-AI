import { Navigate, Route, Routes } from 'react-router-dom';
import PublicLayout from './components/PublicLayout';
import AppLayout from './components/AppLayout';
import ProtectedRoute from './components/ProtectedRoute';
import Landing from './pages/public/Landing';
import Login from './pages/public/Login';
import Register from './pages/public/Register';
import Pricing from './pages/public/Pricing';
import About from './pages/public/About';
import Contact from './pages/public/Contact';
import UserDashboard from './pages/app/UserDashboard';
import Protection from './pages/app/Protection';
import AdminDashboard from './pages/app/AdminDashboard';
import ThreatMonitoring from './pages/app/ThreatMonitoring';
import AttackSimulation from './pages/app/AttackSimulation';
import SecurityReports from './pages/app/SecurityReports';
import UserManagement from './pages/app/UserManagement';
import AccessControl from './pages/app/AccessControl';
import SecuritySettings from './pages/app/SecuritySettings';
import ChangePasswordPage from './pages/app/ChangePasswordPage';

const admin = (el) => <ProtectedRoute admin>{el}</ProtectedRoute>;

export default function App() {
  return (
    <Routes>
      <Route element={<PublicLayout />}>
        <Route path="/" element={<Landing />} />
        <Route path="/login" element={<Login />} />
        <Route path="/register" element={<Register />} />
        <Route path="/pricing" element={<Pricing />} />
        <Route path="/about" element={<About />} />
        <Route path="/contact" element={<Contact />} />
        <Route path="/change-password" element={<ProtectedRoute><ChangePasswordPage /></ProtectedRoute>} />
      </Route>
      <Route path="/app" element={<ProtectedRoute><AppLayout /></ProtectedRoute>}>
        <Route index element={<UserDashboard />} />
        <Route path="protection" element={<Protection />} />
        <Route path="admin" element={admin(<AdminDashboard />)} />
        <Route path="threats" element={admin(<ThreatMonitoring />)} />
        <Route path="simulation" element={admin(<AttackSimulation />)} />
        <Route path="reports" element={admin(<SecurityReports />)} />
        <Route path="users" element={admin(<UserManagement />)} />
        <Route path="access" element={admin(<AccessControl />)} />
        <Route path="settings" element={admin(<SecuritySettings />)} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
