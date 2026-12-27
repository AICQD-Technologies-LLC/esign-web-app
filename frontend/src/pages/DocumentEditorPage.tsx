import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { Plus, Save, Send, Sparkles, Trash2 } from "lucide-react";
import { api, apiFetchBlob } from "../api/client";
import { PdfViewerCanvas } from "../components/PdfViewerCanvas";
import { useI18n } from "../i18n";
import type { FieldType, SignatureField, SignerRecord, WorkflowMode } from "../types";

const PALETTE: Array<{ type: FieldType; label: string; w: number; h: number }> = [
  { type: "signature", label: "Signature", w: 180, h: 36 },
  { type: "initials", label: "Initials", w: 72, h: 28 },
  { type: "name", label: "Printed Name", w: 160, h: 24 },
  { type: "date", label: "Date", w: 115, h: 24 },
  { type: "checkbox", label: "Checkbox", w: 20, h: 20 },
  { type: "text", label: "Text Field", w: 150, h: 24 },
];

export function DocumentEditorPage() {
  const { documentId } = useParams<{ documentId: string }>();
  const { t } = useI18n();
  const navigate = useNavigate();

  const [pdfBlob, setPdfBlob] = useState<Blob | null>(null);
  const [title, setTitle] = useState("Signature Request");
  const [fields, setFields] = useState<SignatureField[]>([]);
  const [selectedFieldId, setSelectedFieldId] = useState<string | null>(null);
  const [workflowMode, setWorkflowMode] = useState<WorkflowMode>("sequential");
  const [reminderDays, setReminderDays] = useState(3);
  const [signers, setSigners] = useState<SignerRecord[]>([
    { name: "Alice Chen (Demo)", email: "alice.signer@example.com", role: "party_a", routing_order: 1, require_otp: false },
    { name: "Marcus Reed (Demo)", email: "marcus.signer@example.com", role: "party_b", routing_order: 2, require_otp: true },
  ]);
  const [notice, setNotice] = useState<string | null>(null);
  const [deliveryFailures, setDeliveryFailures] = useState<Array<{ signer_id: string; email: string; error_message?: string | null }>>([]);
  const [lastRequestId, setLastRequestId] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [signingLinks, setSigningLinks] = useState<Record<string, string> | null>(null);

  useEffect(() => {
    if (!documentId) return;
    apiFetchBlob(`/documents/${encodeURIComponent(documentId)}/pdf`, true)
      .then(setPdfBlob)
      .catch((err) => setNotice(String(err)));
    api.listLibrary().then((res) => {
      const found = res.items.find((d) => d.document_id === documentId);
      if (found) {
        setTitle(found.title);
        setFields(found.fields || []);
      }
    });
  }, [documentId]);

  const addField = (type: FieldType, page = 1, x = 100, y = 120) => {
    const spec = PALETTE.find((p) => p.type === type) ?? PALETTE[0];
    const id = `fld_${Date.now().toString(36)}_${Math.floor(Math.random() * 999)}`;
    const next: SignatureField = {
      field_id: id,
      field_type: type,
      page,
      x,
      y,
      width: spec.w,
      height: spec.h,
      signer_role: signers[0]?.role ?? "signer",
      label: spec.label,
      required: true,
      source: "user",
    };
    setFields((prev) => [...prev, next]);
    setSelectedFieldId(id);
  };

  const selectedField = fields.find((f) => f.field_id === selectedFieldId) ?? null;

  const handleAutoDetect = async () => {
    if (!documentId) return;
    const res = await api.analyzeDocument(documentId);
    setFields(res.suggested_fields);
    setNotice(`Detected ${res.suggested_fields.length} candidate field(s). Review and adjust before sending.`);
  };

  const handleSaveFields = async () => {
    if (!documentId || fields.length === 0) return;
    await api.configureFields(documentId, fields);
    setNotice("Field placements saved to document.");
  };

  const handleCreate = async (sendNow: boolean) => {
    if (!documentId || sending) return;
    setSending(true);
    setDeliveryFailures([]);
    try {
      if (fields.length > 0) {
        await api.configureFields(documentId, fields);
      }
      const created = await api.createRequest({
        document_id: documentId,
        title,
        workflow_mode: workflowMode,
        fields,
        signers,
        reminder_policy: {
          enabled: reminderDays > 0,
          first_reminder_days: Math.max(1, reminderDays),
          repeat_interval_days: Math.max(1, reminderDays),
          max_reminders: 3,
        },
      });
      setLastRequestId(created.request_id);
      if (sendNow) {
        if (!window.confirm(`Send signing invitations for "${title}" to ${signers.length} recipient(s)?`)) {
          navigate("/documents");
          return;
        }
        const sent = await api.sendRequest(created.request_id);
        setSigningLinks(sent.signing_links ?? null);
        const failures = sent.delivery_failures ?? [];
        setDeliveryFailures(failures);
        setNotice(
          failures.length > 0
            ? `Signature request sent (${sent.request_id}), but ${failures.length} email(s) failed to deliver. Use Resend below.`
            : `Signature request sent (${sent.request_id}).`,
        );
      } else {
        setNotice(`Draft signature request saved (${created.request_id}).`);
      }
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "Failed to create/send request");
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-900">{t("editor.title")}</h1>
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            className="mt-1 text-sm font-medium bg-white border border-slate-300 rounded-lg px-3 py-1.5 w-80 max-w-full"
          />
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={handleAutoDetect}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-indigo-200 bg-indigo-50 text-indigo-800 text-xs font-medium hover:bg-indigo-100"
          >
            <Sparkles className="w-3.5 h-3.5" /> {t("editor.autoDetect")}
          </button>
          <button
            type="button"
            onClick={handleSaveFields}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50"
          >
            <Save className="w-3.5 h-3.5" /> {t("editor.saveFields")}
          </button>
          <button
            type="button"
            disabled={sending}
            onClick={() => handleCreate(false)}
            className="px-3 py-2 rounded-lg bg-slate-800 text-white text-xs font-medium hover:bg-slate-900 disabled:opacity-50"
          >
            {t("editor.createDraft")}
          </button>
          <button
            type="button"
            disabled={sending}
            onClick={() => handleCreate(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-brand-600 text-white text-xs font-medium hover:bg-brand-700 disabled:opacity-50"
          >
            <Send className="w-3.5 h-3.5" /> {sending ? "Sending..." : t("editor.createAndSend")}
          </button>
        </div>
      </div>

      {notice && <div className="p-3 rounded-xl bg-blue-50 border border-blue-200 text-xs text-brand-800">{notice}</div>}

      {deliveryFailures.length > 0 && lastRequestId && (
        <div className="p-3.5 rounded-xl bg-amber-50 border border-amber-300 text-xs text-amber-900 space-y-2">
          <div className="font-semibold">Email Delivery Warning — One or more invitations failed:</div>
          {deliveryFailures.map((f) => (
            <div key={f.signer_id}>
              <strong>{f.email}</strong>: {f.error_message || "delivery failed"}
            </div>
          ))}
          <button
            type="button"
            disabled={sending}
            onClick={async () => {
              setSending(true);
              try {
                const res = await api.remindRequest(
                  lastRequestId,
                  deliveryFailures.map((f) => f.signer_id),
                );
                const remFail = res.delivery_failures ?? [];
                setDeliveryFailures(remFail);
                setNotice(remFail.length === 0 ? "Resent failed invitations successfully." : `${remFail.length} email(s) still failed.`);
              } finally {
                setSending(false);
              }
            }}
            className="px-3 py-1.5 rounded-lg bg-amber-700 text-white font-medium hover:bg-amber-800 disabled:opacity-50"
          >
            Resend Failed Invitations
          </button>
        </div>
      )}

      {signingLinks && (
        <div className="p-4 rounded-xl bg-emerald-50 border border-emerald-200 space-y-1.5">
          <div className="font-semibold text-xs text-emerald-900">Active Signing Links (Open in browser to sign without an account):</div>
          {Object.entries(signingLinks).map(([email, url]) => {
            const pathOnly = new URL(url).pathname;
            return (
              <div key={email} className="text-xs flex flex-wrap items-center gap-2">
                <span className="font-medium text-emerald-900">{email}:</span>
                <a href={pathOnly} className="text-brand-700 underline font-mono break-all">
                  {pathOnly}
                </a>
              </div>
            );
          })}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: Field Palette + Selected Field Inspector */}
        <div className="xl:col-span-3 space-y-4">
          <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-sm space-y-2.5">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-500">{t("editor.fieldPalette")}</h2>
            <div className="grid grid-cols-2 gap-2">
              {PALETTE.map((item) => (
                <button
                  key={item.type}
                  type="button"
                  draggable
                  onDragStart={(e) => e.dataTransfer.setData("application/x-aicqd-field-type", item.type)}
                  onClick={() => addField(item.type)}
                  className="px-2.5 py-2 rounded-lg border border-slate-200 bg-slate-50 hover:bg-blue-50 hover:border-brand-600 text-xs font-medium text-slate-800 text-left cursor-grab"
                >
                  + {item.label}
                </button>
              ))}
            </div>
          </div>

          {selectedField && (
            <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-sm space-y-3 text-xs">
              <div className="font-semibold text-slate-900">Field Properties</div>
              <div>
                <label className="block text-slate-500 mb-1">Label</label>
                <input
                  type="text"
                  value={selectedField.label ?? ""}
                  onChange={(e) =>
                    setFields((prev) =>
                      prev.map((f) => (f.field_id === selectedField.field_id ? { ...f, label: e.target.value } : f)),
                    )
                  }
                  className="w-full rounded border border-slate-300 px-2 py-1"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">Assigned Role</label>
                <select
                  value={selectedField.signer_role ?? ""}
                  onChange={(e) =>
                    setFields((prev) =>
                      prev.map((f) => (f.field_id === selectedField.field_id ? { ...f, signer_role: e.target.value } : f)),
                    )
                  }
                  className="w-full rounded border border-slate-300 px-2 py-1 bg-white"
                >
                  <option value="">Any Signer</option>
                  {signers.map((s) => (
                    <option key={s.role + s.email} value={s.role}>
                      {s.role} ({s.name})
                    </option>
                  ))}
                </select>
              </div>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={selectedField.required}
                  onChange={(e) =>
                    setFields((prev) =>
                      prev.map((f) => (f.field_id === selectedField.field_id ? { ...f, required: e.target.checked } : f)),
                    )
                  }
                />
                <span>{selectedField.required ? t("editor.required") : t("editor.optional")}</span>
              </label>
            </div>
          )}

          {/* Signers & Workflow */}
          <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-sm space-y-3 text-xs">
            <div className="font-semibold text-slate-900">{t("editor.signers")}</div>
            <div>
              <label className="block text-slate-500 mb-1">{t("editor.workflowMode")}</label>
              <select
                value={workflowMode}
                onChange={(e) => setWorkflowMode(e.target.value as WorkflowMode)}
                className="w-full rounded border border-slate-300 px-2 py-1.5 bg-white"
              >
                <option value="sequential">{t("editor.sequential")}</option>
                <option value="parallel">{t("editor.parallel")}</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-500 mb-1">Auto-Reminder Interval (Days)</label>
              <input
                type="number"
                min={0}
                max={30}
                value={reminderDays}
                onChange={(e) => setReminderDays(Number(e.target.value))}
                className="w-full rounded border border-slate-300 px-2 py-1"
              />
            </div>

            <div className="space-y-2">
              {signers.map((s, idx) => (
                <div key={idx} className="p-2.5 rounded-lg border border-slate-200 bg-slate-50 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-700">Order #{s.routing_order}</span>
                    {signers.length > 1 && (
                      <button
                        type="button"
                        onClick={() => setSigners((prev) => prev.filter((_, i) => i !== idx))}
                        className="text-rose-600 hover:underline"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                  <input
                    type="text"
                    placeholder="Full Name"
                    value={s.name}
                    onChange={(e) =>
                      setSigners((prev) => prev.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)))
                    }
                    className="w-full rounded border border-slate-300 px-2 py-1 bg-white"
                  />
                  <input
                    type="email"
                    placeholder="Email"
                    value={s.email}
                    onChange={(e) =>
                      setSigners((prev) => prev.map((x, i) => (i === idx ? { ...x, email: e.target.value } : x)))
                    }
                    className="w-full rounded border border-slate-300 px-2 py-1 bg-white"
                  />
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      placeholder="Role (e.g. party_a)"
                      value={s.role}
                      onChange={(e) =>
                        setSigners((prev) => prev.map((x, i) => (i === idx ? { ...x, role: e.target.value } : x)))
                      }
                      className="flex-1 rounded border border-slate-300 px-2 py-1 bg-white"
                    />
                    <label className="flex items-center gap-1 whitespace-nowrap">
                      <input
                        type="checkbox"
                        checked={Boolean(s.require_otp)}
                        onChange={(e) =>
                          setSigners((prev) => prev.map((x, i) => (i === idx ? { ...x, require_otp: e.target.checked } : x)))
                        }
                      />
                      OTP
                    </label>
                  </div>
                </div>
              ))}
            </div>

            <button
              type="button"
              onClick={() =>
                setSigners((prev) => [
                  ...prev,
                  {
                    name: "",
                    email: "",
                    role: `signer_${prev.length + 1}`,
                    routing_order: prev.length + 1,
                    require_otp: false,
                  },
                ])
              }
              className="w-full py-1.5 rounded-lg border border-dashed border-slate-300 hover:bg-slate-50 flex items-center justify-center gap-1 font-medium text-slate-700"
            >
              <Plus className="w-3.5 h-3.5" /> {t("editor.addSigner")}
            </button>
          </div>
        </div>

        {/* Right: Multi-Page PDF.js Canvas */}
        <div className="xl:col-span-9">
          <PdfViewerCanvas
            pdfBlob={pdfBlob}
            fields={fields}
            mode="edit"
            selectedFieldId={selectedFieldId}
            onSelectField={setSelectedFieldId}
            onUpdateField={(updated) =>
              setFields((prev) => prev.map((f) => (f.field_id === updated.field_id ? updated : f)))
            }
            onDeleteField={(fid) => setFields((prev) => prev.filter((f) => f.field_id !== fid))}
            onDropNewField={(type, page, x, y) => addField(type, page, x, y)}
          />
        </div>
      </div>
    </div>
  );
}
