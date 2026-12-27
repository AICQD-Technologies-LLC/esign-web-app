import React from "react";
import { Link, useLocation } from "react-router-dom";
import {
  FileText,
  Globe,
  LayoutDashboard,
  Layers,
  LogOut,
  Settings,
  ShieldCheck,
} from "lucide-react";
import { useI18n } from "../i18n";
import type { UserProfile } from "../types";

interface LayoutProps {
  user: UserProfile;
  onLogout: () => void;
  children: React.ReactNode;
}

export function Layout({ user, onLogout, children }: LayoutProps) {
  const { t, locale, setLocale } = useI18n();
  const location = useLocation();

  const navItems = [
    { to: "/", label: t("nav.dashboard"), icon: LayoutDashboard },
    { to: "/documents", label: t("nav.documents"), icon: FileText },
    { to: "/templates", label: t("nav.templates"), icon: Layers },
    { to: "/settings", label: t("nav.settings"), icon: Settings },
  ];

  return (
    <div className="min-h-screen flex flex-col md:flex-row bg-slate-50">
      <aside className="w-full md:w-64 bg-slate-900 text-slate-100 flex flex-col shrink-0">
        <div className="px-5 py-5 border-b border-slate-800 flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-brand-600 flex items-center justify-center shadow-sm">
            <ShieldCheck className="w-5 h-5 text-white" />
          </div>
          <div>
            <div className="font-semibold text-base tracking-tight">{t("app.name")}</div>
            <div className="text-[11px] text-slate-400">sign.example.com</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active =
              item.to === "/" ? location.pathname === "/" : location.pathname.startsWith(item.to);
            return (
              <Link
                key={item.to}
                to={item.to}
                className={`flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                  active
                    ? "bg-brand-600 text-white"
                    : "text-slate-300 hover:bg-slate-800 hover:text-white"
                }`}
              >
                <Icon className="w-4 h-4" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 space-y-3">
          <button
            type="button"
            onClick={() => setLocale(locale === "en" ? "zh-CN" : "en")}
            className="w-full flex items-center justify-center gap-2 px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
          >
            <Globe className="w-3.5 h-3.5" />
            <span>{locale === "en" ? "切换到简体中文" : "Switch to English"}</span>
          </button>

          <div className="text-xs text-slate-400 truncate">
            <div className="text-slate-200 font-medium truncate">{user.full_name}</div>
            <div className="truncate">{user.email} ({user.role})</div>
          </div>

          <button
            type="button"
            onClick={onLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 text-xs font-medium text-slate-200"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>{t("nav.logout")}</span>
          </button>
        </div>
      </aside>

      <main className="flex-1 min-w-0 p-4 md:p-8 overflow-y-auto">{children}</main>
    </div>
  );
}
