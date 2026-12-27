import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Bell, Download, FileCheck, FileUp, Search, Send, Slash } from "lucide-react";
import { api, apiFetchBlob } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";
import { useI18n } from "../i18n";
import type { DocumentLibraryItem, SignatureRequestRecord } from "../types";

export function DocumentsPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [library, setLibrary] = useState<DocumentLibraryItem[]>([]);
  const [requests, setRequests] = useState<SignatureRequestRecord[]>([]);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [deliveryWarning, setDeliveryWarning] = useState<{
    requestId: string;
    failures: Array<{ signer_id: string; email: string; error_message?: string | null }>;
  } | null>(null);
  const [failedOutbox, setFailedOutbox] = useState<
    Array<{
      id: string;
      request_id: string;
      signer_id: string;
      recipient_email: string;
      template_type: string;
      attempt_count: number;
      max_attempts: number;
      last_error: string | null;
    }>
  >([]);
  const [sendingId, setSendingId] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);

  const loadData = async () => {
    const [libRes, reqRes, outboxRes] = await Promise.all([
      api.listLibrary(search || undefined),
      api.listRequests(statusFilter || undefined, search || undefined),
      api.listEmailOutbox(undefined, "failed").catch(() => ({ items: [] })),
    ]);
    setLibrary(libRes.items);
    setRequests(reqRes.items);
    setFailedOutbox(outboxRes.items);
  };

  useEffect(() => {
    loadData().catch((err) => setMessage(String(err)));
  }, [statusFilter]);

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setMessage(null);
    try {
      const created = await api.uploadDocument(file, file.name.replace(/\.pdf$/i, ""));
      setMessage(`Uploaded "${created.title}" (SHA-256: ${created.sha256.slice(0, 16)}...)`);
      await loadData();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setUploading(false);
    }
  };

  const triggerDownload = async (path: string, filename: string) => {
    const blob = await apiFetchBlob(path, true);
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-bold text-slate-900">{t("documents.title")}</h1>
        <label className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-brand-600 hover:bg-brand-700 text-white text-sm font-medium cursor-pointer shadow-sm">
          <FileUp className="w-4 h-4" />
          <span>{uploading ? "..." : t("documents.upload")}</span>
          <input type="file" accept="application/pdf" onChange={handleUpload} className="hidden" />
        </label>
      </div>

      {message && (
        <div className="p-3.5 rounded-xl bg-blue-50 border border-blue-200 text-brand-800 text-xs">{message}</div>
      )}

      {failedOutbox.length > 0 && (
        <div className="p-3.5 rounded-xl bg-rose-50 border border-rose-300 text-rose-900 text-xs space-y-2">
          <div className="font-semibold">
            Failed Email Deliveries ({failedOutbox.length}) — Automatic retries stopped after maximum attempts:
          </div>
          {failedOutbox.map((item) => (
            <div key={item.id} className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-rose-200">
              <div>
                <strong>{item.recipient_email}</strong> ({item.template_type}) · Attempts: {item.attempt_count}/
                {item.max_attempts} · Error: {item.last_error || "delivery failed"}
              </div>
              <button
                type="button"
                disabled={sendingId !== null}
                onClick={async () => {
                  setSendingId(item.id);
                  try {
                    const res = await api.resendOutboxEmail(item.request_id, item.id);
                    if (res.delivery.status === "sent") {
                      setMessage(`Manually resent ${item.template_type} email to ${item.recipient_email}.`);
                    } else {
                      setMessage(
                        `Manual resend to ${item.recipient_email} failed: ${res.delivery.error_message || "transport error"}`,
                      );
                    }
                    await loadData();
                  } catch (err) {
                    setMessage(err instanceof Error ? err.message : "Manual resend failed");
                  } finally {
                    setSendingId(null);
                  }
                }}
                className="px-3 py-1 rounded-lg bg-rose-700 text-white font-medium hover:bg-rose-800 disabled:opacity-50"
              >
                {sendingId === item.id ? "Resending..." : "Manual Resend"}
              </button>
            </div>
          ))}
        </div>
      )}

      {deliveryWarning && (
        <div className="p-3.5 rounded-xl bg-amber-50 border border-amber-300 text-amber-900 text-xs space-y-2">
          <div className="font-semibold">Email Delivery Warning — Some recipients did not receive their link:</div>
          {deliveryWarning.failures.map((f) => (
            <div key={f.signer_id}>
              <strong>{f.email}</strong>: {f.error_message || "delivery failed"}
            </div>
          ))}
          <button
            type="button"
            disabled={sendingId !== null}
            onClick={async () => {
              setSendingId(deliveryWarning.requestId);
              try {
                const res = await api.remindRequest(
                  deliveryWarning.requestId,
                  deliveryWarning.failures.map((f) => f.signer_id),
                );
                const remFail = res.delivery_failures ?? [];
                if (remFail.length === 0) {
                  setDeliveryWarning(null);
                  setMessage("Resent failed invitations successfully.");
                } else {
                  setDeliveryWarning({ requestId: deliveryWarning.requestId, failures: remFail });
                }
              } finally {
                setSendingId(null);
              }
            }}
            className="px-3 py-1.5 rounded-lg bg-amber-700 text-white font-medium hover:bg-amber-800 disabled:opacity-50"
          >
            Resend Failed Invitations
          </button>
        </div>
      )}

      {/* Search & Filter */}
      <div className="flex flex-wrap gap-3 bg-white p-3.5 rounded-2xl border border-slate-200 shadow-sm">
        <div className="flex-1 min-w-[220px] relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && loadData()}
            placeholder={t("documents.searchPlaceholder")}
            className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-300"
          />
        </div>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-lg border border-slate-300 px-3 py-2 text-sm bg-white"
        >
          <option value="">{t("documents.allStatuses")}</option>
          {["draft", "sent", "viewed", "partially_signed", "completed", "declined", "expired", "canceled"].map((s) => (
            <option key={s} value={s}>
              {t(`status.${s}`)}
            </option>
          ))}
        </select>
        <button
          type="button"
          onClick={() => loadData()}
          className="px-4 py-2 rounded-lg bg-slate-900 text-white text-sm font-medium hover:bg-slate-800"
        >
          Search
        </button>
      </div>

      {/* Uploaded Document Library */}
      <section className="bg-white border border-slate-200 rounded-2xl overflow-hidden shadow-sm">
        <div className="px-5 py-3.5 border-b border-slate-200 font-semibold text-sm text-slate-900">
          PDF Library & Version Control ({library.length})
        </div>
        <div className="divide-y divide-slate-100">
          {library.map((doc) => (
            <div key={doc.document_id} className="p-4 flex flex-wrap items-center justify-between gap-4 hover:bg-slate-50">
              <div>
                <div className="font-medium text-sm text-slate-900">{doc.title}</div>
                <div className="text-xs text-slate-500 mt-0.5">
                  {doc.filename} · v{doc.current_version} · {doc.page_count} page(s) · Scan:{" "}
                  <span className="text-emerald-700 font-medium">{doc.malware_scan_status}</span> · SHA-256:{" "}
                  <span className="font-mono">{doc.sha256.slice(0, 12)}</span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => navigate(`/documents/${doc.document_id}/edit`)}
                className="px-3.5 py-2 rounded-lg bg-brand-600 hover:bg-brand-700 text-white text-xs font-medium"
              >
                {t("documents.prepare")}
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Signature Requests */}
      <section className="bg-white border border-slate-200 rounded-2xl overflow-hidden shadow-sm">
        <div className="px-5 py-3.5 border-b border-slate-200 font-semibold text-sm text-slate-900">
          Signature Requests ({requests.length})
        </div>
        <div className="divide-y divide-slate-100">
          {requests.length === 0 ? (
            <div className="p-5 text-sm text-slate-500">No signature requests yet. Select a PDF above to prepare fields and send.</div>
          ) : (
            requests.map((req) => (
              <div key={req.request_id} className="p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-sm text-slate-900">{req.title}</span>
                      <StatusBadge status={req.status} />
                      <span className="text-[11px] uppercase tracking-wide text-slate-500 bg-slate-100 px-2 py-0.5 rounded">
                        {req.workflow_mode}
                      </span>
                    </div>
                    <div className="text-xs text-slate-500 mt-1">
                      Signers: {req.signers.map((s) => `${s.name} [${s.status}]`).join(" · ")}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {req.status === "draft" && (
                      <button
                        type="button"
                        disabled={sendingId === req.request_id}
                        onClick={async () => {
                          if (!window.confirm(`Send signature invitations for "${req.title}"?`)) return;
                          setSendingId(req.request_id);
                          setDeliveryWarning(null);
                          try {
                            const sent = await api.sendRequest(req.request_id);
                            const failures = sent.delivery_failures ?? [];
                            if (failures.length > 0) {
                              setDeliveryWarning({ requestId: req.request_id, failures });
                            }
                            setMessage(
                              failures.length > 0
                                ? `Sent "${req.title}" with ${failures.length} email delivery failure(s).`
                                : `Sent "${req.title}".`,
                            );
                            await loadData();
                          } catch (err) {
                            setMessage(err instanceof Error ? err.message : "Failed to send");
                          } finally {
                            setSendingId(null);
                          }
                        }}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-brand-600 text-white text-xs font-medium hover:bg-brand-700 disabled:opacity-50"
                      >
                        <Send className="w-3.5 h-3.5" /> {sendingId === req.request_id ? "Sending..." : t("documents.send")}
                      </button>
                    )}

                    {["sent", "viewed", "partially_signed"].includes(req.status) && (
                      <>
                        <button
                          type="button"
                          disabled={sendingId === req.request_id}
                          onClick={async () => {
                            if (!window.confirm(`Send reminder to pending signers of "${req.title}"?`)) return;
                            setSendingId(req.request_id);
                            try {
                              const rem = await api.remindRequest(req.request_id);
                              const failures = rem.delivery_failures ?? [];
                              if (failures.length > 0) {
                                setDeliveryWarning({ requestId: req.request_id, failures });
                                setMessage(`Reminder sent for "${req.title}" with ${failures.length} failure(s).`);
                              } else {
                                setDeliveryWarning(null);
                                setMessage(`Reminder sent for "${req.title}".`);
                              }
                            } finally {
                              setSendingId(null);
                            }
                          }}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-300 text-xs font-medium hover:bg-slate-50 disabled:opacity-50"
                        >
                          <Bell className="w-3.5 h-3.5" /> {t("documents.remind")}
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            const reason = window.prompt("Cancel reason:", "Updated terms");
                            if (!reason) return;
                            await api.cancelRequest(req.request_id, reason);
                            setMessage(`Canceled "${req.title}".`);
                            await loadData();
                          }}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-rose-200 text-rose-700 text-xs font-medium hover:bg-rose-50"
                        >
                          <Slash className="w-3.5 h-3.5" /> {t("documents.cancel")}
                        </button>
                      </>
                    )}

                    <button
                      type="button"
                      onClick={() => triggerDownload(`/signature-requests/${req.request_id}/document`, `${req.request_id}.pdf`)}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-300 text-xs font-medium hover:bg-slate-50"
                    >
                      <Download className="w-3.5 h-3.5" /> {t("documents.downloadPdf")}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        triggerDownload(
                          `/signature-requests/${req.request_id}/audit-certificate`,
                          `${req.request_id}_audit_certificate.pdf`,
                        )
                      }
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-emerald-200 text-emerald-800 bg-emerald-50 text-xs font-medium hover:bg-emerald-100"
                    >
                      <FileCheck className="w-3.5 h-3.5" /> {t("documents.downloadAudit")}
                    </button>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
}
