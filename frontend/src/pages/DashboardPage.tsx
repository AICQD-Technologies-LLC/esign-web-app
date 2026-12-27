import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CheckCircle2, Clock, FileText, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { api } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";
import { useI18n } from "../i18n";
import type { SignatureRequestRecord } from "../types";

export function DashboardPage() {
  const { t } = useI18n();
  const [summary, setSummary] = useState<Awaited<ReturnType<typeof api.dashboardSummary>> | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .dashboardSummary()
      .then(setSummary)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load dashboard"));
  }, []);

  if (error) return <div className="p-4 rounded-xl bg-rose-50 text-rose-700 text-sm">{error}</div>;
  if (!summary) return <div className="text-sm text-slate-500">Loading...</div>;

  const cards = [
    { label: t("dashboard.totalDocuments"), value: summary.metrics.total_documents, icon: FileText, color: "text-brand-600 bg-blue-50" },
    { label: t("dashboard.drafts"), value: summary.metrics.draft_requests, icon: Clock, color: "text-slate-600 bg-slate-100" },
    { label: t("dashboard.pending"), value: summary.metrics.pending_signatures, icon: Clock, color: "text-amber-700 bg-amber-50" },
    { label: t("dashboard.completed"), value: summary.metrics.completed_documents, icon: CheckCircle2, color: "text-emerald-700 bg-emerald-50" },
    { label: t("dashboard.expiredDeclined"), value: summary.metrics.expired_or_declined, icon: XCircle, color: "text-rose-700 bg-rose-50" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">{t("dashboard.title")}</h1>
          <p className="text-sm text-slate-500">{t("app.tagline")}</p>
        </div>

        <div
          className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-xl border text-xs font-medium ${
            summary.audit_chain.verified
              ? "bg-emerald-50 border-emerald-200 text-emerald-800"
              : "bg-rose-50 border-rose-200 text-rose-800"
          }`}
        >
          {summary.audit_chain.verified ? <ShieldCheck className="w-4 h-4" /> : <ShieldAlert className="w-4 h-4" />}
          <span>
            {summary.audit_chain.verified ? t("dashboard.auditVerified") : t("dashboard.auditFailed")} (
            {summary.audit_chain.total_events})
          </span>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div key={c.label} className="bg-white border border-slate-200 rounded-2xl p-4 shadow-sm">
              <div className={`w-9 h-9 rounded-xl flex items-center justify-center mb-3 ${c.color}`}>
                <Icon className="w-4 h-4" />
              </div>
              <div className="text-2xl font-bold text-slate-900">{c.value}</div>
              <div className="text-xs text-slate-500 mt-0.5">{c.label}</div>
            </div>
          );
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Signer Progress */}
        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-semibold text-slate-900">{t("dashboard.signerProgress")}</h2>
            <Link to="/documents" className="text-xs text-brand-600 hover:underline">
              {t("nav.documents")} →
            </Link>
          </div>
          {summary.signer_progress.length === 0 ? (
            <p className="text-sm text-slate-500">No active signature requests awaiting signatures.</p>
          ) : (
            <div className="space-y-3">
              {summary.signer_progress.map((req: SignatureRequestRecord) => (
                <div key={req.request_id} className="p-3.5 rounded-xl border border-slate-200 bg-slate-50/70">
                  <div className="flex items-center justify-between gap-2 mb-2">
                    <span className="font-medium text-sm text-slate-900 truncate">{req.title}</span>
                    <StatusBadge status={req.status} />
                  </div>
                  <div className="space-y-1">
                    {req.signers.map((s) => (
                      <div key={s.signer_id ?? s.email} className="flex items-center justify-between text-xs text-slate-600">
                        <span>
                          #{s.routing_order} {s.name} ({s.email})
                        </span>
                        <span className="font-medium capitalize">{s.status}</span>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Recent Audit Activity */}
        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
          <h2 className="font-semibold text-slate-900 mb-4">{t("dashboard.recentActivity")}</h2>
          <div className="space-y-2.5">
            {summary.recent_activity.map((ev) => (
              <div key={ev.id} className="flex items-start justify-between gap-3 text-xs border-b border-slate-100 pb-2">
                <div>
                  <span className="font-mono font-semibold text-brand-700">{ev.event_type}</span>
                  <div className="text-slate-500">{ev.actor_email || "system"}</div>
                </div>
                <span className="text-slate-400 font-mono shrink-0">{ev.created_at}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
