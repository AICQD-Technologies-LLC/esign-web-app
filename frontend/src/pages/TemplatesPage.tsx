import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Layers, Send } from "lucide-react";
import { api } from "../api/client";
import { useI18n } from "../i18n";
import type { TemplateItem } from "../types";

export function TemplatesPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [templates, setTemplates] = useState<TemplateItem[]>([]);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    api.listTemplates().then((res) => setTemplates(res.items));
  }, []);

  const launchFromTemplate = async (tpl: TemplateItem) => {
    const firstEmail = window.prompt(`Enter email for role "${tpl.roles[0]}":`, "signer1@example.com");
    if (!firstEmail) return;
    const signers = tpl.roles.map((role, idx) => ({
      name: role.replace("_", " ").toUpperCase(),
      email: idx === 0 ? firstEmail : `signer${idx + 1}@example.com`,
      role,
      routing_order: idx + 1,
    }));
    const req = await api.createRequest({
      template_id: tpl.template_id,
      title: `${tpl.name} — ${new Date().toISOString().slice(0, 10)}`,
      workflow_mode: tpl.default_workflow_mode,
      signers,
    });
    setMessage(`Draft request "${req.title}" created from template (${req.request_id}).`);
    navigate("/documents");
  };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-slate-900">{t("templates.title")}</h1>
      {message && <div className="p-3 rounded-xl bg-blue-50 text-brand-800 text-xs">{message}</div>}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {templates.map((tpl) => (
          <div key={tpl.template_id} className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm flex flex-col justify-between gap-4">
            <div>
              <div className="flex items-center gap-2 text-brand-700 font-semibold text-base">
                <Layers className="w-4 h-4" />
                <span>{tpl.name}</span>
              </div>
              <p className="text-xs text-slate-600 mt-1.5">{tpl.description}</p>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {tpl.roles.map((r) => (
                  <span key={r} className="text-[11px] bg-slate-100 text-slate-700 px-2 py-0.5 rounded-full">
                    Role: {r}
                  </span>
                ))}
                <span className="text-[11px] bg-blue-50 text-brand-700 px-2 py-0.5 rounded-full">
                  {tpl.fields.length} field(s) · {tpl.default_workflow_mode}
                </span>
              </div>
            </div>
            <button
              type="button"
              onClick={() => launchFromTemplate(tpl)}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-xl bg-brand-600 hover:bg-brand-700 text-white text-xs font-medium"
            >
              <Send className="w-3.5 h-3.5" /> {t("templates.useTemplate")}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
