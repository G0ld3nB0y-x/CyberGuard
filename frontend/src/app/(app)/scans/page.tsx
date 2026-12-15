"use client";
import { Radar } from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { SEV_DOT, ScanStatusBadge } from "@/components/findings/badges";
import { PageHeader } from "@/components/page-header";
import { LaunchScanDialog } from "@/components/scans/launch-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/states";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { SEVERITIES, atLeast, type ScanList } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { formatDate } from "@/lib/utils";

const PAGE = 20;

function ScansInner() {
  const { t, locale } = useI18n();
  const { current } = useOrg();
  const params = useSearchParams();
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState(false);
  const preselect = params.get("asset");
  const canRun = atLeast(current?.role ?? undefined, "analyst");
  const list = useApi<ScanList>(current ? `/organizations/${current.id}/scans?limit=${PAGE}&offset=${offset}` : null);

  useEffect(() => { if (preselect && canRun) setOpen(true); }, [preselect, canRun]);
  const running = list.data?.items.some((s) => s.status === "running" || s.status === "queued");
  useEffect(() => {
    if (!running) return;
    const id = setInterval(list.reload, 4000);
    return () => clearInterval(id);
  }, [running, list.reload]);

  if (!current) return null;
  const total = list.data?.total ?? 0;
  const launch = canRun && <Button onClick={() => setOpen(true)}><Radar className="h-4 w-4" aria-hidden /> {t("scan.launch")}</Button>;

  return (
    <>
      <PageHeader title={t("scan.title")} actions={launch} />
      <Card>
        {list.loading && !list.data ? <div className="space-y-3 p-5"><Skeleton className="h-10" /><Skeleton className="h-10" /></div>
          : list.error ? <ErrorState title={t("err.title")} message={list.error} onRetry={list.reload} retryLabel={t("common.retry")} />
          : !list.data?.items.length ? <EmptyState icon={Radar} title={t("scan.empty")} body={t("scan.emptyBody")} action={launch || undefined} />
          : <>
              <div className="overflow-x-auto"><table className="w-full text-sm">
                <thead><tr className="border-b border-line text-left text-xs text-muted">
                  <th className="px-5 py-3 font-medium">{t("scan.when")}</th><th className="px-5 py-3 font-medium">{t("scan.assets")}</th>
                  <th className="px-5 py-3 font-medium">{t("scan.profile")}</th><th className="px-5 py-3 font-medium">{t("finding.status")}</th>
                  <th className="hidden px-5 py-3 font-medium md:table-cell">{t("scan.result")}</th></tr></thead>
                <tbody className="divide-y divide-line">
                  {list.data.items.map((s) => (
                    <tr key={s.id} className="hover:bg-raised/40">
                      <td className="whitespace-nowrap px-5 py-3"><Link href={`/scans/${s.id}`} className="font-medium hover:text-brand">
                        <time dateTime={s.created_at}>{formatDate(s.created_at, locale, current.timezone)}</time></Link></td>
                      <td className="max-w-64 truncate px-5 py-3 text-muted">{s.asset_values.join(", ")}{s.target_count > s.asset_values.length ? ` +${s.target_count - s.asset_values.length}` : ""}</td>
                      <td className="px-5 py-3"><Badge>{t(`scan.profile.${s.profile}`)}</Badge></td>
                      <td className="px-5 py-3"><ScanStatusBadge status={s.status} /></td>
                      <td className="hidden px-5 py-3 md:table-cell">
                        {["completed", "partial"].includes(s.status) ? (
                          <span className="flex gap-3">{SEVERITIES.filter((v) => (s.summary[v] ?? 0) > 0).map((v) => (
                            <span key={v} className="flex items-center gap-1 text-xs"><span className={`h-2 w-2 rounded-full ${SEV_DOT[v]}`} aria-hidden />{s.summary[v]} {t(`sev.${v}`)}</span>))}
                            {!SEVERITIES.some((v) => (s.summary[v] ?? 0) > 0) && <span className="text-xs text-muted">{t("dash.vulnsOk")}</span>}</span>
                        ) : <span className="text-muted">—</span>}
                      </td>
                    </tr>))}
                </tbody></table></div>
              {total > PAGE && <div className="flex items-center justify-between border-t border-line px-5 py-3 text-sm text-muted">
                <span>{offset + 1}–{Math.min(offset + PAGE, total)} {t("asset.of")} {total}</span>
                <div className="flex gap-2">
                  <Button variant="secondary" size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>{t("page.prev")}</Button>
                  <Button variant="secondary" size="sm" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>{t("page.next")}</Button>
                </div></div>}
            </>}
      </Card>
      <LaunchScanDialog orgId={current.id} open={open} onOpenChange={setOpen} preselect={preselect} />
    </>
  );
}

export default function ScansPage() { return <Suspense><ScansInner /></Suspense>; }
