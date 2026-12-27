import { useEffect, useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { api, getAuthToken, setAuthToken } from "./api/client";
import { Layout } from "./components/Layout";
import { I18nProvider } from "./i18n";
import { DashboardPage } from "./pages/DashboardPage";
import { DocumentEditorPage } from "./pages/DocumentEditorPage";
import { DocumentsPage } from "./pages/DocumentsPage";
import { LoginPage } from "./pages/LoginPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SignerPortalPage } from "./pages/SignerPortalPage";
import { TemplatesPage } from "./pages/TemplatesPage";
import type { UserProfile } from "./types";

function AuthenticatedShell() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [checked, setChecked] = useState(false);

  useEffect(() => {
    const token = getAuthToken();
    if (!token) {
      setChecked(true);
      return;
    }
    api
      .me()
      .then(setUser)
      .catch(() => setAuthToken(null))
      .finally(() => setChecked(true));
  }, []);

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // ignore
    }
    setAuthToken(null);
    setUser(null);
  };

  if (!checked) return <div className="p-8 text-sm text-slate-500">Loading Open E-Sign...</div>;
  if (!user) return <LoginPage onLoggedIn={setUser} />;

  return (
    <Layout user={user} onLogout={handleLogout}>
      <Routes>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/documents" element={<DocumentsPage />} />
        <Route path="/documents/:documentId/edit" element={<DocumentEditorPage />} />
        <Route path="/templates" element={<TemplatesPage />} />
        <Route path="/settings" element={<SettingsPage user={user} />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  );
}

export function App() {
  return (
    <I18nProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/sign/:token" element={<SignerPortalPage />} />
          <Route path="/*" element={<AuthenticatedShell />} />
        </Routes>
      </BrowserRouter>
    </I18nProvider>
  );
}
