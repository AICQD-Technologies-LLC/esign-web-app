import { useI18n } from "../i18n";
import type { SignatureStatus } from "../types";

const STATUS_STYLES: Record<string, string> = {
  draft: "bg-slate-100 text-slate-700 border-slate-200",
  sent: "bg-blue-50 text-blue-700 border-blue-200",
  viewed: "bg-indigo-50 text-indigo-700 border-indigo-200",
  partially_signed: "bg-amber-50 text-amber-800 border-amber-200",
  completed: "bg-emerald-50 text-emerald-800 border-emerald-200",
  declined: "bg-rose-50 text-rose-800 border-rose-200",
  expired: "bg-orange-50 text-orange-800 border-orange-200",
  canceled: "bg-zinc-100 text-zinc-600 border-zinc-200",
};

export function StatusBadge({ status }: { status: SignatureStatus | string }) {
  const { t } = useI18n();
  const cls = STATUS_STYLES[status] ?? STATUS_STYLES.draft;
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${cls}`}>
      {t(`status.${status}`)}
    </span>
  );
}
