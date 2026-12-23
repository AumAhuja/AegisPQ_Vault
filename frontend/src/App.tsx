import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { VaultProvider, useVault } from './context/VaultContext';
import { AppShell } from './components/AppShell';
import { LandingPage } from './pages/LandingPage';
import { AuthPage } from './pages/AuthPage';
import { DashboardPage } from './pages/DashboardPage';
import { VaultPage } from './pages/VaultPage';
import { SecurityCenterPage } from './pages/SecurityCenterPage';
import { ZkVerificationPage } from './pages/ZkVerificationPage';
import { KeyManagementPage } from './pages/KeyManagementPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { SettingsPage } from './pages/SettingsPage';

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { loading, isAuthenticated } = useVault();
  if (loading) {
    return (
      <div className="min-h-screen bg-midnight-950 flex items-center justify-center text-xs font-mono text-cyan-400">
        Initializing Post-Quantum Vault Session...
      </div>
    );
  }
  if (!isAuthenticated) {
    return <Navigate to="/auth" replace />;
  }
  return <>{children}</>;
}

export function App() {
  return (
    <VaultProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/auth" element={<AuthPage />} />
          <Route
            path="/app"
            element={
              <ProtectedRoute>
                <AppShell />
              </ProtectedRoute>
            }
          >
            <Route index element={<Navigate to="/app/dashboard" replace />} />
            <Route path="dashboard" element={<DashboardPage />} />
            <Route path="vault" element={<VaultPage />} />
            <Route path="security" element={<SecurityCenterPage />} />
            <Route path="zkp" element={<ZkVerificationPage />} />
            <Route path="keys" element={<KeyManagementPage />} />
            <Route path="audit" element={<AuditLogsPage />} />
            <Route path="settings" element={<SettingsPage />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </VaultProvider>
  );
}

export default App;
