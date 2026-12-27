import { useEffect, useState } from "react";
import { CheckCircle2, KeyRound, Lock, Shield, Users, Webhook } from "lucide-react";
import { api, setAuthToken } from "../api/client";
import { useI18n } from "../i18n";
import type { UserProfile } from "../types";

export function SettingsPage({ user }: { user: UserProfile }) {
  const { t } = useI18n();
  const [org, setOrg] = useState<{ name: string; brand_color: string; email_footer: string; retention_days: number; auto_delete_expired: boolean } | null>(null);
  const [apiKeys, setApiKeys] = useState<Array<{ id: string; name: string; key_prefix: string; revoked_at: string | null }>>([]);
  const [webhooks, setWebhooks] = useState<Array<{ id: string; url: string; events: string[] }>>([]);
  const [users, setUsers] = useState<Array<UserProfile & { is_active?: number }>>([]);
  const [approvals, setApprovals] = useState<
    Array<{ approval_id: string; action: string; resource_id: string; status: string; summary: Record<string, unknown>; expires_at: string }>
  >([]);
  const [approvedToken, setApprovedToken] = useState<string | null>(null);
  const [newKeyName, setNewKeyName] = useState("AI Agent / MCP Integration");
  const [createdKey, setCreatedKey] = useState<string | null>(null);
  const [webhookUrl, setWebhookUrl] = useState("");
  const [mfaSecret, setMfaSecret] = useState<string | null>(null);
  const [mfaUri, setMfaUri] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const isAdmin = user.role === "owner" || user.role === "admin";

  const refreshApprovals = () => api.listApprovals("pending").then((r) => setApprovals(r.items));

  useEffect(() => {
    api.getOrgSettings().then(setOrg);
    refreshApprovals().catch(() => {});
    if (isAdmin) {
      api.listApiKeys().then((r) => setApiKeys(r.items));
      api.listWebhooks().then((r) => setWebhooks(r.items));
      api.listUsers().then((r) => setUsers(r.items));
    }
  }, [isAdmin]);

  return (
    <div className="space-y-6 max-w-4xl">
      <h1 className="text-2xl font-bold text-slate-900">{t("settings.title")}</h1>
      {notice && <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs">{notice}</div>}
      {error && <div className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-700 text-xs">{error}</div>}

      {/* Pending Human Approvals for AI Agent Requests (Issue 16) */}
      <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-3">
        <div className="flex items-center gap-2 font-semibold text-sm text-slate-900">
          <CheckCircle2 className="w-4 h-4 text-brand-600" />
          <span>Pending Human Approvals (AI Agent Actions)</span>
        </div>
        {approvedToken && (
          <div className="p-3 rounded-lg bg-amber-50 border border-amber-200 text-xs">
            Single-use approval token (pass to your agent once): <code className="font-mono break-all">{approvedToken}</code>
          </div>
        )}
        {approvals.length === 0 ? (
          <p className="text-xs text-slate-500">No pending agent actions awaiting human approval.</p>
        ) : (
          <div className="space-y-3">
            {approvals.map((ap) => {
              const s = ap.summary as {
                document_title?: string;
                document_version?: number;
                document_sha256?: string;
                workflow_mode?: string;
                email_subject?: string | null;
                email_message?: string | null;
                expires_at?: string | null;
                reminder_policy?: Record<string, unknown>;
                signers?: Array<{
                  name: string;
                  email: string;
                  role: string;
                  routing_order: number;
                  require_otp?: boolean;
                  personal_message?: string | null;
                  status?: string;
                }>;
                fields?: Array<{
                  field_id: string;
                  field_type: string;
                  page: number;
                  signer_role?: string;
                  signer_id?: string;
                  required?: boolean;
                }>;
                action_payload?: Record<string, unknown>;
              };
              return (
                <div key={ap.approval_id} className="p-4 rounded-xl border border-slate-200 bg-slate-50 space-y-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">
                      {ap.action} on <code className="font-mono">{ap.resource_id}</code>
                    </span>
                    <span className="text-slate-500">Approval expires: {ap.expires_at}</span>
                  </div>

                  {/* Document & Workflow Metadata */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 bg-white p-2.5 rounded-lg border border-slate-200">
                    <div>
                      <span className="text-slate-500">Document:</span>{" "}
                      <strong>{s.document_title || "—"}</strong>{" "}
                      {s.document_version != null && <span className="text-slate-500">(v{s.document_version})</span>}
                    </div>
                    <div>
                      <span className="text-slate-500">Workflow Order:</span>{" "}
                      <strong className="uppercase">{s.workflow_mode || "—"}</strong>
                    </div>
                    <div className="md:col-span-2 break-all">
                      <span className="text-slate-500">Document SHA-256:</span>{" "}
                      <code className="font-mono text-[11px]">{s.document_sha256 || "—"}</code>
                    </div>
                    <div>
                      <span className="text-slate-500">Request Expires:</span>{" "}
                      <strong>{s.expires_at || "Default"}</strong>
                    </div>
                    <div>
                      <span className="text-slate-500">Reminders:</span>{" "}
                      <code className="font-mono text-[11px]">{JSON.stringify(s.reminder_policy || {})}</code>
                    </div>
                    {(s.email_subject || s.email_message) && (
                      <div className="md:col-span-2">
                        <span className="text-slate-500">Email Subject / Message:</span>{" "}
                        <strong>{s.email_subject || "(default)"}</strong> — {s.email_message || "(none)"}
                      </div>
                    )}
                  </div>

                  {/* Prominent Security Warning when Email OTP is disabled for any signer */}
                  {Array.isArray(s.signers) && s.signers.some((sig) => !sig.require_otp) && (
                    <div className="p-2.5 rounded-lg bg-amber-50 border border-amber-300 text-amber-900 font-medium">
                      Warning: Email OTP verification is disabled for one or more signers (require_otp=false). Anyone with the signing link can sign without verifying email ownership.
                    </div>
                  )}

                  {/* Signers with OTP & Personal Message */}
                  {Array.isArray(s.signers) && s.signers.length > 0 && (
                    <div className="bg-white p-2.5 rounded-lg border border-slate-200 space-y-1">
                      <div className="font-semibold text-slate-700">Signers ({s.signers.length})</div>
                      {s.signers.map((sig, idx) => (
                        <div key={`${sig.email}-${idx}`} className="flex flex-wrap items-center gap-2 text-[11px] text-slate-700">
                          <span className="px-1.5 py-0.5 rounded bg-slate-100 font-mono">#{sig.routing_order}</span>
                          <strong>{sig.name}</strong> ({sig.email}) — role: <code className="font-mono">{sig.role}</code>
                          <span className={sig.require_otp ? "px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 font-medium" : "text-slate-400"}>
                            {sig.require_otp ? "OTP Required" : "No OTP"}
                          </span>
                          {sig.personal_message && (
                            <span className="text-slate-600 italic">Note: &ldquo;{sig.personal_message}&rdquo;</span>
                          )}
                        </div>
                      ))}
                    </div>
                  )}

                  {/* All Fields */}
                  {Array.isArray(s.fields) && s.fields.length > 0 && (
                    <div className="bg-white p-2.5 rounded-lg border border-slate-200 space-y-1">
                      <div className="font-semibold text-slate-700">Fields ({s.fields.length})</div>
                      <div className="flex flex-wrap gap-1.5">
                        {s.fields.map((f) => (
                          <span key={f.field_id} className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-[11px] font-mono">
                            {f.field_id} ({f.field_type}, p{f.page}, {f.signer_role || f.signer_id || "any"}, {f.required ? "req" : "opt"})
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  <details className="text-[11px]">
                    <summary className="cursor-pointer text-slate-500 hover:text-slate-700">Full Signed Approval Payload (JSON)</summary>
                    <pre className="mt-1 text-[11px] bg-white p-2 rounded border border-slate-200 overflow-x-auto">
                      {JSON.stringify(ap.summary, null, 2)}
                    </pre>
                  </details>

                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={async () => {
                        setError(null);
                        try {
                          const res = await api.approveRequest(ap.approval_id);
                          setApprovedToken(res.approval_token);
                          setNotice(`Approved ${ap.approval_id}.`);
                          await refreshApprovals();
                        } catch (err) {
                          setError(err instanceof Error ? err.message : "Failed to approve request");
                        }
                      }}
                      className="px-3 py-1.5 rounded-lg bg-emerald-600 text-white font-medium hover:bg-emerald-700"
                    >
                      Approve Action
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        setError(null);
                        try {
                          await api.rejectApproval(ap.approval_id);
                          setNotice(`Rejected ${ap.approval_id}.`);
                          await refreshApprovals();
                        } catch (err) {
                          setError(err instanceof Error ? err.message : "Failed to reject request");
                        }
                      }}
                      className="px-3 py-1.5 rounded-lg border border-rose-200 text-rose-700 font-medium hover:bg-rose-50"
                    >
                      Reject
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Organization Branding & Retention */}
      {org && (
        <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-4">
          <h2 className="font-semibold text-sm text-slate-900">{t("settings.branding")}</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block text-slate-500 mb-1">Organization Name</label>
              <input
                type="text"
                value={org.name}
                onChange={(e) => setOrg({ ...org, name: e.target.value })}
                className="w-full rounded-lg border border-slate-300 px-3 py-2"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">Brand Primary Color</label>
              <input
                type="color"
                value={org.brand_color}
                onChange={(e) => setOrg({ ...org, brand_color: e.target.value })}
                className="h-9 w-24 rounded border border-slate-300"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">Email Footer</label>
              <input
                type="text"
                value={org.email_footer}
                onChange={(e) => setOrg({ ...org, email_footer: e.target.value })}
                className="w-full rounded-lg border border-slate-300 px-3 py-2"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">Document Retention Policy (Days)</label>
              <input
                type="number"
                value={org.retention_days}
                onChange={(e) => setOrg({ ...org, retention_days: Number(e.target.value) })}
                className="w-full rounded-lg border border-slate-300 px-3 py-2"
              />
            </div>
          </div>
          {isAdmin && (
            <button
              type="button"
              onClick={async () => {
                await api.updateOrgSettings(org);
                setNotice("Organization settings updated.");
              }}
              className="px-4 py-2 rounded-lg bg-brand-600 text-white text-xs font-medium hover:bg-brand-700"
            >
              Save Settings
            </button>
          )}
        </section>
      )}

      {/* Change Password (Issue 1) */}
      <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-3">
        <div className="flex items-center gap-2 font-semibold text-sm text-slate-900">
          <Lock className="w-4 h-4 text-brand-600" />
          <span>Change Password (Invalidates Active Sessions)</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <input
            type="password"
            placeholder="Current password"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2"
          />
          <input
            type="password"
            placeholder="New password (min 12 characters)"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2"
          />
        </div>
        <button
          type="button"
          onClick={async () => {
            setError(null);
            try {
              await api.changePassword(currentPassword, newPassword);
              setAuthToken(null);
              window.location.reload();
            } catch (err) {
              setError(err instanceof Error ? err.message : "Password change failed");
            }
          }}
          className="px-3.5 py-2 rounded-lg bg-slate-900 text-white text-xs font-medium hover:bg-slate-800"
        >
          Update Password & Sign Out
        </button>
      </section>

      {/* Admin TOTP MFA */}
      <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-3">
        <div className="flex items-center gap-2 font-semibold text-sm text-slate-900">
          <Shield className="w-4 h-4 text-brand-600" />
          <span>{t("settings.mfa")}</span>
        </div>
        <p className="text-xs text-slate-600">
          Status: <strong>{user.mfa_enabled ? "Enabled (TOTP Active)" : "Not enabled"}</strong>
        </p>
        {!mfaSecret ? (
          <button
            type="button"
            onClick={async () => {
              const res = await api.mfaSetup();
              setMfaSecret(res.secret);
              setMfaUri(res.otpauth_uri);
            }}
            className="px-3.5 py-2 rounded-lg border border-brand-600 text-brand-700 text-xs font-medium hover:bg-blue-50"
          >
            Enroll Authenticator App (TOTP)
          </button>
        ) : (
          <div className="space-y-2 text-xs bg-slate-50 p-3.5 rounded-xl border border-slate-200">
            <div>
              Secret Key: <code className="font-mono bg-white px-2 py-0.5 rounded border">{mfaSecret}</code>
            </div>
            <div className="break-all text-slate-500">URI: {mfaUri}</div>
            <div className="flex gap-2 pt-1">
              <input
                type="text"
                placeholder="Enter 6-digit code"
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                className="rounded border border-slate-300 px-2.5 py-1.5 font-mono"
              />
              <button
                type="button"
                onClick={async () => {
                  await api.mfaEnable(mfaCode);
                  setNotice("MFA enabled on your account.");
                  setMfaSecret(null);
                }}
                className="px-3 py-1.5 rounded bg-brand-600 text-white font-medium"
              >
                Verify & Enable
              </button>
            </div>
          </div>
        )}
      </section>

      {/* API Keys for AI Agents / MCP */}
      {isAdmin && (
        <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-3">
          <div className="flex items-center gap-2 font-semibold text-sm text-slate-900">
            <KeyRound className="w-4 h-4 text-brand-600" />
            <span>{t("settings.apiKeys")}</span>
          </div>
          <div className="flex gap-2">
            <input
              type="text"
              value={newKeyName}
              onChange={(e) => setNewKeyName(e.target.value)}
              className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-xs"
            />
            <button
              type="button"
              onClick={async () => {
                const res = await api.createApiKey(newKeyName);
                setCreatedKey(res.api_key);
                const list = await api.listApiKeys();
                setApiKeys(list.items);
              }}
              className="px-3.5 py-2 rounded-lg bg-brand-600 text-white text-xs font-medium"
            >
              Generate API Key
            </button>
          </div>
          {createdKey && (
            <div className="p-3 rounded-lg bg-amber-50 border border-amber-200 text-xs">
              Copy now (shown once): <code className="font-mono break-all">{createdKey}</code>
            </div>
          )}
          <div className="divide-y divide-slate-100 text-xs">
            {apiKeys.map((k) => (
              <div key={k.id} className="py-2 flex items-center justify-between">
                <span>
                  <strong>{k.name}</strong> ({k.key_prefix}...) {k.revoked_at ? "[REVOKED]" : ""}
                </span>
                {!k.revoked_at && (
                  <button
                    type="button"
                    onClick={async () => {
                      await api.revokeApiKey(k.id);
                      const list = await api.listApiKeys();
                      setApiKeys(list.items);
                    }}
                    className="text-rose-600 hover:underline"
                  >
                    Revoke
                  </button>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Webhooks */}
      {isAdmin && (
        <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-3">
          <div className="flex items-center gap-2 font-semibold text-sm text-slate-900">
            <Webhook className="w-4 h-4 text-brand-600" />
            <span>{t("settings.webhooks")}</span>
          </div>
          <div className="flex gap-2">
            <input
              type="url"
              placeholder="https://your-app.example.com/webhooks/esign-agent-skill"
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-xs"
            />
            <button
              type="button"
              onClick={async () => {
                if (!webhookUrl) return;
                setError(null);
                try {
                  const res = await api.createWebhook(webhookUrl, ["*"]);
                  setNotice(`Webhook created. Signing secret: ${res.secret}`);
                  setWebhookUrl("");
                  const list = await api.listWebhooks();
                  setWebhooks(list.items);
                } catch (err) {
                  setError(err instanceof Error ? err.message : "Failed to add webhook");
                }
              }}
              className="px-3.5 py-2 rounded-lg bg-slate-900 text-white text-xs font-medium"
            >
              Add Webhook
            </button>
          </div>
          <div className="space-y-1 text-xs text-slate-600">
            {webhooks.map((w) => (
              <div key={w.id} className="font-mono">
                {w.url} ({w.events.join(", ")})
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Users & Disable / Enable (Issue 1) */}
      {isAdmin && (
        <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-3">
          <div className="flex items-center gap-2 font-semibold text-sm text-slate-900">
            <Users className="w-4 h-4 text-brand-600" />
            <span>{t("settings.users")}</span>
          </div>
          <div className="divide-y divide-slate-100 text-xs">
            {users.map((u) => {
              const active = u.is_active !== 0;
              return (
                <div key={u.id} className="py-2 flex items-center justify-between gap-2">
                  <span>
                    <strong>{u.full_name}</strong> ({u.email}) {!active && <span className="text-rose-600">[DISABLED]</span>}
                  </span>
                  <div className="flex items-center gap-2">
                    <span className="uppercase bg-slate-100 px-2 py-0.5 rounded font-medium">{u.role}</span>
                    {u.id !== user.id && (
                      <button
                        type="button"
                        onClick={async () => {
                          if (active) {
                            await api.disableUser(u.id);
                            setNotice(`Disabled ${u.email} and revoked active sessions/API keys.`);
                          } else {
                            await api.enableUser(u.id);
                            setNotice(`Re-enabled ${u.email}.`);
                          }
                          const list = await api.listUsers();
                          setUsers(list.items);
                        }}
                        className={active ? "text-rose-600 hover:underline" : "text-emerald-700 hover:underline"}
                      >
                        {active ? "Disable" : "Enable"}
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
