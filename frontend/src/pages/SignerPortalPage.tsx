import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { CheckCircle2, Download, Globe, KeyRound, ShieldCheck, XCircle } from "lucide-react";
import { api, apiFetchBlob } from "../api/client";
import { PdfViewerCanvas } from "../components/PdfViewerCanvas";
import { SignaturePadModal } from "../components/SignaturePadModal";
import { useI18n } from "../i18n";
import type { SignatureField, SignatureValue } from "../types";

export function SignerPortalPage() {
  const { token } = useParams<{ token: string }>();
  const { t, locale, setLocale } = useI18n();

  const [session, setSession] = useState<Awaited<ReturnType<typeof api.getPublicSession>> | null>(null);
  const [pdfBlob, setPdfBlob] = useState<Blob | null>(null);
  const [fieldValues, setFieldValues] = useState<Record<string, unknown>>({});
  const [activeSigField, setActiveSigField] = useState<SignatureField | null>(null);
  const [consentChecked, setConsentChecked] = useState(false);
  const [otpCode, setOtpCode] = useState("");
  const [otpHint, setOtpHint] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState(false);

  const loadSession = async () => {
    if (!token) return;
    setError(null);
    try {
      const s = await api.getPublicSession(token);
      setSession(s);
      setConsentChecked(s.signer.consent_accepted);
      // Pre-fill date and printed name conveniences
      const defaults: Record<string, unknown> = {};
      for (const f of s.fields) {
        if (f.field_type === "date") defaults[f.field_id] = new Date().toISOString().slice(0, 10);
        if (f.field_type === "name") defaults[f.field_id] = s.signer.name;
      }
      setFieldValues((prev) => ({ ...defaults, ...prev }));

      if (!s.signer.otp_required) {
        const blob = await apiFetchBlob(`/public/sign/${encodeURIComponent(token)}/pdf`, false);
        setPdfBlob(blob);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to open signing session");
    }
  };

  useEffect(() => {
    loadSession();
  }, [token]);

  const handleRequestOtp = async () => {
    if (!token) return;
    await api.requestPublicOtp(token);
    setOtpHint("Verification code sent to your email address. Enter the 6-digit code below.");
  };

  const handleVerifyOtp = async () => {
    if (!token) return;
    setError(null);
    try {
      await api.verifyPublicOtp(token, otpCode);
      await loadSession();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid verification code");
    }
  };

  const handleSubmit = async () => {
    if (!token) return;
    setError(null);
    try {
      const res = await api.submitPublicSignature(token, consentChecked, fieldValues);
      setSubmitted(true);
      setStatusMessage(`Signed at ${res.signed_at} (Status: ${res.request_status}).`);
      await loadSession();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit signature");
    }
  };

  const handleDecline = async () => {
    if (!token) return;
    const reason = window.prompt("Please provide a reason for declining to sign:");
    if (!reason) return;
    await api.declinePublicSignature(token, reason);
    setStatusMessage("You have declined to sign this document.");
    await loadSession();
  };

  const downloadCompleted = async () => {
    if (!token) return;
    const blob = await apiFetchBlob(`/public/sign/${encodeURIComponent(token)}/completed-pdf`, false);
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${session?.title || "signed_document"}.pdf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (error && !session) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4 bg-slate-100">
        <div className="bg-white border border-rose-200 rounded-2xl p-6 max-w-md w-full text-center space-y-2">
          <XCircle className="w-10 h-10 text-rose-600 mx-auto" />
          <h1 className="font-semibold text-slate-900">Signing Link Unavailable</h1>
          <p className="text-xs text-slate-600">{error}</p>
        </div>
      </div>
    );
  }

  if (!session) return <div className="p-8 text-center text-sm text-slate-500">Loading secure document...</div>;

  return (
    <div className="min-h-screen bg-slate-100 pb-12">
      <header className="bg-slate-900 text-white px-4 md:px-8 py-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-brand-600 flex items-center justify-center">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="font-semibold text-sm">{session.organization.name} · Open E-Sign</div>
            <div className="text-[11px] text-slate-300">{t("signer.noAccount")}</div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setLocale(locale === "en" ? "zh-CN" : "en")}
          className="inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700"
        >
          <Globe className="w-3.5 h-3.5" /> {locale === "en" ? "中文" : "EN"}
        </button>
      </header>

      <div className="max-w-5xl mx-auto p-4 md:p-6 space-y-5">
        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-bold text-slate-900">{session.title}</h1>
            <p className="text-xs text-slate-500 mt-0.5">
              Signer: <strong>{session.signer.name}</strong> ({session.signer.email}) · SHA-256:{" "}
              <span className="font-mono">{session.document.sha256.slice(0, 14)}</span>
            </p>
          </div>
          {session.status === "completed" && (
            <button
              type="button"
              onClick={downloadCompleted}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-medium"
            >
              <Download className="w-4 h-4" /> Download Signed PDF
            </button>
          )}
        </div>

        {error && <div className="p-3.5 rounded-xl bg-rose-50 border border-rose-200 text-rose-700 text-xs">{error}</div>}
        {statusMessage && (
          <div className="p-4 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-900 text-xs flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{statusMessage}</span>
          </div>
        )}

        {/* Optional Email OTP Gate */}
        {session.signer.otp_required ? (
          <div className="bg-white border border-slate-200 rounded-2xl p-6 max-w-md mx-auto space-y-4 shadow-sm">
            <div className="flex items-center gap-2 font-semibold text-slate-900">
              <KeyRound className="w-5 h-5 text-brand-600" />
              <span>Email Verification Required</span>
            </div>
            <p className="text-xs text-slate-600">{t("signer.otpPrompt")}</p>
            <button
              type="button"
              onClick={handleRequestOtp}
              className="w-full py-2 rounded-lg border border-brand-600 text-brand-700 text-xs font-medium hover:bg-blue-50"
            >
              {t("signer.sendOtp")}
            </button>
            {otpHint && <div className="p-2.5 rounded-lg bg-blue-50 text-brand-800 text-xs">{otpHint}</div>}
            <div className="flex gap-2">
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                placeholder="6-digit code"
                value={otpCode}
                onChange={(e) => setOtpCode(e.target.value)}
                className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono tracking-widest"
              />
              <button
                type="button"
                onClick={handleVerifyOtp}
                className="px-4 py-2 rounded-lg bg-brand-600 text-white text-xs font-medium hover:bg-brand-700"
              >
                {t("signer.verifyOtp")}
              </button>
            </div>
          </div>
        ) : (
          <>
            <PdfViewerCanvas
              pdfBlob={pdfBlob}
              fields={session.fields}
              mode="sign"
              fieldValues={fieldValues}
              onClickSignField={(field) => setActiveSigField(field)}
              onChangeFieldValue={(fid, value) => setFieldValues((prev) => ({ ...prev, [fid]: value }))}
            />

            {session.signer.status !== "signed" && session.signer.status !== "declined" && !submitted && (
              <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-4">
                <div className="text-xs font-semibold text-slate-900">{t("signer.consentTitle")}</div>
                <p className="text-xs text-slate-600 leading-relaxed">{session.consent_disclosure}</p>
                <label className="flex items-start gap-2.5 text-xs text-slate-800 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={consentChecked}
                    onChange={(e) => setConsentChecked(e.target.checked)}
                    className="mt-0.5 w-4 h-4 accent-brand-600"
                  />
                  <span>{t("signer.consentCheckbox")}</span>
                </label>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                  <button
                    type="button"
                    onClick={handleDecline}
                    className="px-4 py-2 rounded-xl border border-rose-200 text-rose-700 text-xs font-medium hover:bg-rose-50"
                  >
                    {t("signer.decline")}
                  </button>
                  <button
                    type="button"
                    disabled={!consentChecked}
                    onClick={handleSubmit}
                    className="px-6 py-2.5 rounded-xl bg-brand-600 hover:bg-brand-700 text-white text-sm font-semibold disabled:opacity-50 shadow-sm"
                  >
                    {t("signer.completeSigning")}
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>

      <SignaturePadModal
        open={activeSigField !== null}
        title={activeSigField?.field_type === "initials" ? "Adopt Initials" : "Adopt Electronic Signature"}
        defaultName={
          activeSigField?.field_type === "initials"
            ? session.signer.name
                .split(" ")
                .map((p) => p[0])
                .join("")
                .toUpperCase()
            : session.signer.name
        }
        onClose={() => setActiveSigField(null)}
        onApply={(val: SignatureValue) => {
          if (activeSigField) {
            setFieldValues((prev) => ({ ...prev, [activeSigField.field_id]: val }));
          }
          setActiveSigField(null);
        }}
      />
    </div>
  );
}
