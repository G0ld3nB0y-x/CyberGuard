"use client";
import { Activity, Lock } from "lucide-react";
import { PageHeader } from "@/components/page-header";
import { Card } from "@/components/ui/card";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/states";
import { auditLabel } from "@/lib/audit-labels";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { atLeast, type AuditEntry } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { formatDate } from "@/lib/utils";

export default function AuditPage() {
  const { t, locale } = useI18n();
  const { current } = useOrg();
  const allowed = atLeast(current?.role ?? undefined, "admin");
  const logs = useApi<AuditEntry[]>(current && allowed ? `/organizations/${current.id}/audit-logs?limit=100` : null);
  if (!current) return null;
  return (
    <>
      <PageHeader title={t("audit.title")} />
      <Card>
        {!allowed ? <EmptyState icon={Lock} title={t("audit.forbidden")} />
          : logs.loading ? <div className="space-y-3 p-5"><Skeleton className="h-9" /><Skeleton className="h-9" /></div>
          : logs.error ? <ErrorState title={t("err.title")} message={logs.error} onRetry={logs.reload} retryLabel={t("common.retry")} />
          : !logs.data?.length ? <EmptyState icon={Activity} title={t("audit.empty")} />
          : <div className="overflow-x-auto"><table className="w-full text-sm">
              <thead><tr className="border-b border-line text-left text-xs text-muted">
                <th className="px-5 py-3 font-medium">{t("audit.when")}</th><th className="px-5 py-3 font-medium">{t("audit.action")}</th>
                <th className="hidden px-5 py-3 font-medium md:table-cell">IP</th></tr></thead>
              <tbody className="divide-y divide-line">
                {logs.data.map((a) => (
                  <tr key={a.id}>
                    <td className="whitespace-nowrap px-5 py-3 text-muted"><time dateTime={a.created_at}>{formatDate(a.created_at, locale, current.timezone)}</time></td>
                    <td className="px-5 py-3">{auditLabel(a.action, locale)}</td>
                    <td className="hidden px-5 py-3 font-mono text-xs text-muted md:table-cell">{(a as AuditEntry & { ip_address?: string }).ip_address ?? "—"}</td>
                  </tr>))}
              </tbody></table></div>}
      </Card>
    </>
  );
}
