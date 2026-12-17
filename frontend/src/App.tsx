import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import type { ReactNode } from "react";
import { AuthProvider, useAuth } from "./lib/auth";
import { AppShell } from "./components/layout";
import { ToastProvider } from "./components/toast";
import { Spinner } from "./components/ui";
import LoginPage from "./pages/Login";
import OverviewPage from "./pages/Overview";
import ServersPage from "./pages/Servers";
import ServerDetailPage from "./pages/ServerDetail";
import AuditsPage from "./pages/Audits";
import AuditDetailPage from "./pages/AuditDetail";
import FindingsPage from "./pages/Findings";
import ReportsPage from "./pages/Reports";
import RulesPage from "./pages/Rules";
import DocsPage from "./pages/Docs";
import DocArticlePage from "./pages/DocArticle";
import SettingsPage from "./pages/Settings";
import NotFoundPage from "./pages/NotFound";

function RequireAuth({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth();
  const location = useLocation();
  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <Spinner label="Checking session" />
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  return <>{children}</>;
}

export default function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route
            element={
              <RequireAuth>
                <AppShell />
              </RequireAuth>
            }
          >
            <Route index element={<OverviewPage />} />
            <Route path="/servers" element={<ServersPage />} />
            <Route path="/servers/:id" element={<ServerDetailPage />} />
            <Route path="/audits" element={<AuditsPage />} />
            <Route path="/audits/:id" element={<AuditDetailPage />} />
            <Route path="/findings" element={<FindingsPage />} />
            <Route path="/findings/:id" element={<FindingsPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/rules" element={<RulesPage />} />
            <Route path="/docs" element={<DocsPage />} />
            <Route path="/docs/:category/:slug" element={<DocArticlePage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="*" element={<NotFoundPage />} />
          </Route>
        </Routes>
      </AuthProvider>
    </ToastProvider>
  );
}
