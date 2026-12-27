import React, { useState } from "react";
import { Globe, Lock, ShieldCheck } from "lucide-react";
import { api, setAuthToken } from "../api/client";
import { useI18n } from "../i18n";
import type { UserProfile } from "../types";

export function LoginPage({ onLoggedIn }: { onLoggedIn: (user: UserProfile) => void }) {
  const { t, locale, setLocale } = useI18n();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.login(email, password, mfaRequired ? totpCode : undefined);
      if (res.mfa_required) {
        setMfaRequired(true);
        setLoading(false);
        return;
      }
      if (res.access_token && res.user) {
        setAuthToken(res.access_token);
        onLoggedIn(res.user);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-brand-800 to-slate-900 flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-white rounded-2xl shadow-2xl border border-slate-200 overflow-hidden">
        <div className="px-6 py-6 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-brand-600 flex items-center justify-center text-white">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-lg font-bold text-slate-900">{t("app.name")}</h1>
              <p className="text-xs text-slate-500">sign.example.com</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setLocale(locale === "en" ? "zh-CN" : "en")}
            className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border border-slate-300 text-slate-700 hover:bg-white"
          >
            <Globe className="w-3.5 h-3.5" />
            {locale === "en" ? "中文" : "EN"}
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <h2 className="text-base font-semibold text-slate-900">{t("auth.title")}</h2>

          {error && <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 text-xs">{error}</div>}

          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">{t("auth.email")}</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:ring-2 focus:ring-brand-600 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">{t("auth.password")}</label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:ring-2 focus:ring-brand-600 focus:outline-none"
            />
          </div>

          {mfaRequired && (
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">{t("auth.totp")}</label>
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="123456"
                className="w-full rounded-lg border border-brand-600 px-3 py-2 text-sm font-mono tracking-widest"
              />
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 rounded-lg bg-brand-600 hover:bg-brand-700 text-white font-medium text-sm flex items-center justify-center gap-2 disabled:opacity-60"
          >
            <Lock className="w-4 h-4" />
            <span>{loading ? "..." : t("auth.submit")}</span>
          </button>

          <p className="text-[11px] text-slate-500 bg-slate-50 border border-slate-200 rounded-lg p-2.5">
            Sign in with your organization account. Recipients with a signing link do not need an account.
          </p>
        </form>
      </div>
    </div>
  );
}
