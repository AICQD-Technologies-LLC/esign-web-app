import type {
  DocumentLibraryItem,
  SignatureField,
  SignatureRequestRecord,
  SignerRecord,
  TemplateItem,
  UserProfile,
  WorkflowMode,
} from "../types";

const API_BASE = "/api/v1";

export function getAuthToken(): string | null {
  return localStorage.getItem("esign_token");
}

export function setAuthToken(token: string | null): void {
  if (token) {
    localStorage.setItem("esign_token", token);
  } else {
    localStorage.removeItem("esign_token");
  }
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers ?? {});
  const token = getAuthToken();
  if (token && !path.startsWith("/public/")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(init.body instanceof FormData) && init.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
    const detail = typeof errBody.detail === "string" ? errBody.detail : JSON.stringify(errBody.detail ?? errBody);
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export async function apiFetchBlob(path: string, auth = true): Promise<Blob> {
  const headers = new Headers();
  const token = getAuthToken();
  if (auth && token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const res = await fetch(`${API_BASE}${path}`, { headers });
  if (!res.ok) {
    throw new Error(`Failed to fetch PDF (HTTP ${res.status})`);
  }
  return res.blob();
}

export const api = {
  login: (email: string, password: string, totpCode?: string) =>
    apiFetch<{ access_token?: string; user?: UserProfile; mfa_required?: boolean; message?: string }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password, totp_code: totpCode || undefined }),
    }),
  logout: () => apiFetch<{ ok: boolean }>("/auth/logout", { method: "POST" }),
  changePassword: (currentPassword: string, newPassword: string) =>
    apiFetch<{ password_changed: boolean }>("/auth/change-password", {
      method: "POST",
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    }),
  me: () => apiFetch<UserProfile>("/auth/me"),
  mfaSetup: () => apiFetch<{ secret: string; otpauth_uri: string }>("/auth/mfa/setup", { method: "POST" }),
  mfaEnable: (code: string) =>
    apiFetch<{ mfa_enabled: boolean }>("/auth/mfa/enable", { method: "POST", body: JSON.stringify({ code }) }),

  dashboardSummary: () =>
    apiFetch<{
      metrics: {
        total_documents: number;
        draft_requests: number;
        pending_signatures: number;
        completed_documents: number;
        expired_or_declined: number;
      };
      audit_chain: { verified: boolean; total_events: number; error: string | null };
      recent_activity: Array<{
        id: string;
        event_type: string;
        actor_email: string | null;
        request_id: string | null;
        document_id: string | null;
        created_at: string;
      }>;
      signer_progress: SignatureRequestRecord[];
    }>("/dashboard/summary"),

  listLibrary: (search?: string) =>
    apiFetch<{ items: DocumentLibraryItem[]; total: number }>(
      `/documents/library${search ? `?search=${encodeURIComponent(search)}` : ""}`,
    ),

  uploadDocument: (file: File, title?: string, folder = "General") => {
    const fd = new FormData();
    fd.append("file", file);
    if (title) fd.append("title", title);
    fd.append("folder", folder);
    return apiFetch<{ document_id: string; title: string; sha256: string; page_count: number }>("/documents", {
      method: "POST",
      body: fd,
    });
  },

  uploadDocumentVersion: (documentId: string, file: File, changeNote: string) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("change_note", changeNote);
    return apiFetch<{ document_id: string; version_number: number; sha256: string }>(
      `/documents/${encodeURIComponent(documentId)}/versions`,
      { method: "POST", body: fd },
    );
  },

  analyzeDocument: (documentId: string) =>
    apiFetch<{ suggested_fields: SignatureField[]; security_warnings: string[]; untrusted_content: boolean }>(
      `/documents/${encodeURIComponent(documentId)}/analyze`,
      { method: "POST", body: JSON.stringify({}) },
    ),

  configureFields: (documentId: string, fields: SignatureField[]) =>
    apiFetch<{ document_id: string; fields: SignatureField[] }>(
      `/documents/${encodeURIComponent(documentId)}/fields`,
      { method: "PUT", body: JSON.stringify({ fields, replace_existing: true }) },
    ),

  listRequests: (status?: string, search?: string) => {
    const q = new URLSearchParams();
    if (status) q.set("status", status);
    if (search) q.set("search", search);
    const qs = q.toString();
    return apiFetch<{ items: SignatureRequestRecord[]; total: number }>(`/documents${qs ? `?${qs}` : ""}`);
  },

  createRequest: (payload: {
    document_id?: string;
    template_id?: string;
    title: string;
    workflow_mode: WorkflowMode;
    fields?: SignatureField[];
    signers: SignerRecord[];
    reminder_policy?: { enabled: boolean; first_reminder_days: number; repeat_interval_days: number; max_reminders: number };
    expires_at?: string;
  }) =>
    apiFetch<SignatureRequestRecord>("/signature-requests", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  sendRequest: (requestId: string) =>
    apiFetch<SignatureRequestRecord>(`/signature-requests/${encodeURIComponent(requestId)}/send`, {
      method: "POST",
      body: JSON.stringify({}),
    }),

  remindRequest: (requestId: string, signerIds?: string[]) =>
    apiFetch<{
      reminded_signer_ids: string[];
      email_deliveries?: Array<{ signer_id: string; email: string; status: string; error_message?: string | null }>;
      delivery_failures?: Array<{ signer_id: string; email: string; status: string; error_message?: string | null }>;
    }>(`/signature-requests/${encodeURIComponent(requestId)}/remind`, {
      method: "POST",
      body: JSON.stringify({ only_pending: true, ...(signerIds && signerIds.length ? { signer_ids: signerIds } : {}) }),
    }),

  cancelRequest: (requestId: string, reason: string) =>
    apiFetch<SignatureRequestRecord>(`/signature-requests/${encodeURIComponent(requestId)}/cancel`, {
      method: "POST",
      body: JSON.stringify({ reason, notify_signers: true }),
    }),

  listEmailOutbox: (requestId?: string, status?: string) => {
    const q = new URLSearchParams();
    if (requestId) q.set("request_id", requestId);
    if (status) q.set("status", status);
    const qs = q.toString();
    return apiFetch<{
      items: Array<{
        id: string;
        request_id: string;
        signer_id: string;
        recipient_email: string;
        template_type: string;
        status: string;
        attempt_count: number;
        max_attempts: number;
        last_error: string | null;
        updated_at: string;
      }>;
    }>(`/email-outbox${qs ? `?${qs}` : ""}`);
  },

  resendOutboxEmail: (requestId: string, outboxId: string) =>
    apiFetch<{
      outbox_id: string;
      delivery: { signer_id: string; email: string; status: string; error_message?: string | null };
    }>(`/signature-requests/${encodeURIComponent(requestId)}/outbox/${encodeURIComponent(outboxId)}/resend`, {
      method: "POST",
    }),

  listTemplates: () => apiFetch<{ items: TemplateItem[] }>("/templates"),
  createTemplate: (payload: {
    name: string;
    description: string;
    document_id: string;
    default_workflow_mode: WorkflowMode;
    roles: string[];
    fields: SignatureField[];
  }) => apiFetch<TemplateItem>("/templates", { method: "POST", body: JSON.stringify(payload) }),

  getOrgSettings: () =>
    apiFetch<{
      id: string;
      name: string;
      brand_color: string;
      logo_url: string | null;
      email_footer: string;
      retention_days: number;
      auto_delete_expired: boolean;
    }>("/organization/settings"),

  updateOrgSettings: (payload: Record<string, unknown>) =>
    apiFetch("/organization/settings", { method: "PUT", body: JSON.stringify(payload) }),

  listUsers: () => apiFetch<{ items: Array<UserProfile & { is_active?: number }> }>("/users"),
  createUser: (payload: { email: string; full_name: string; password: string; role: string; locale: string }) =>
    apiFetch<UserProfile>("/users", { method: "POST", body: JSON.stringify(payload) }),
  disableUser: (userId: string) =>
    apiFetch<{ id: string; is_active: boolean }>(`/users/${encodeURIComponent(userId)}/disable`, { method: "POST" }),
  enableUser: (userId: string) =>
    apiFetch<{ id: string; is_active: boolean }>(`/users/${encodeURIComponent(userId)}/enable`, { method: "POST" }),

  listApprovals: (status?: string) =>
    apiFetch<{
      items: Array<{
        approval_id: string;
        action: string;
        resource_id: string;
        status: string;
        content_hash: string;
        summary: Record<string, unknown>;
        expires_at: string;
        created_at: string;
      }>;
    }>(`/approvals${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  approveRequest: (approvalId: string) =>
    apiFetch<{ approval_id: string; approval_token: string; status: string }>(
      `/approvals/${encodeURIComponent(approvalId)}/approve`,
      { method: "POST" },
    ),
  rejectApproval: (approvalId: string) =>
    apiFetch<{ approval_id: string; status: string }>(`/approvals/${encodeURIComponent(approvalId)}/reject`, {
      method: "POST",
    }),

  listApiKeys: () =>
    apiFetch<{ items: Array<{ id: string; name: string; key_prefix: string; scopes: string[]; revoked_at: string | null }> }>(
      "/api-keys",
    ),
  createApiKey: (name: string) =>
    apiFetch<{ id: string; name: string; api_key: string; scopes: string[] }>("/api-keys", {
      method: "POST",
      body: JSON.stringify({ name }),
    }),
  revokeApiKey: (id: string) => apiFetch(`/api-keys/${encodeURIComponent(id)}/revoke`, { method: "POST" }),

  listWebhooks: () => apiFetch<{ items: Array<{ id: string; url: string; events: string[]; is_active: number }> }>("/webhooks"),
  createWebhook: (url: string, events: string[]) =>
    apiFetch<{ id: string; url: string; secret: string }>("/webhooks", {
      method: "POST",
      body: JSON.stringify({ url, events }),
    }),

  // --- Public Accountless Signer Portal ---
  getPublicSession: (token: string) =>
    apiFetch<{
      request_id: string;
      title: string;
      status: string;
      organization: { name: string; brand_color: string; logo_url: string | null };
      document: { id: string; title: string; filename: string; page_count: number; sha256: string };
      signer: {
        signer_id: string;
        name: string;
        email: string;
        role: string;
        status: string;
        consent_accepted: boolean;
        otp_required: boolean;
        otp_verified: boolean;
      };
      consent_disclosure: string;
      fields: SignatureField[];
    }>(`/public/sign/${encodeURIComponent(token)}`),

  requestPublicOtp: (token: string) =>
    apiFetch<{ sent: boolean; expires_at: string; dev_otp_code?: string }>(
      `/public/sign/${encodeURIComponent(token)}/otp/request`,
      { method: "POST" },
    ),

  verifyPublicOtp: (token: string, code: string) =>
    apiFetch<{ verified: boolean }>(`/public/sign/${encodeURIComponent(token)}/otp/verify`, {
      method: "POST",
      body: JSON.stringify({ code }),
    }),

  submitPublicSignature: (token: string, consentAccepted: boolean, fieldValues: Record<string, unknown>) =>
    apiFetch<{ signed: boolean; request_status: string; signed_at: string }>(
      `/public/sign/${encodeURIComponent(token)}/submit`,
      {
        method: "POST",
        body: JSON.stringify({
          consent_accepted: consentAccepted,
          consent_text_version: "esign-ueta-v1.0",
          field_values: fieldValues,
        }),
      },
    ),

  declinePublicSignature: (token: string, reason: string) =>
    apiFetch<{ declined: boolean }>(`/public/sign/${encodeURIComponent(token)}/decline`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
};
