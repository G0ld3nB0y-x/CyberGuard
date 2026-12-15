"use client";
import { ArrowLeft, Loader2 } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { SEV_DOT, ScanStatusBadge } from "@/components/findings/badges";
import { TargetCard } from "@/components/scans/target-card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody } from "@/components/ui/card";
import { ErrorState, Skeleton } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { SEVERITIES, atLeast, type Scan } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { formatDate } from "@/lib/utils";

export default function ScanDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { t, locale } = useI18n();
  const { current } = useOrg();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const scan = useApi<Scan>(current ? `/organizations/${current.id}/scans/${id}` : null);
  const running = scan.data?.status === "running" || scan.data?.status === "queued";

  useEffect(() => {
    if (!running) return;
    const timer = setInterval(scan.reload, 3000);   // live progress while the scanner works
    return () => clearInterval(timer);
  }, [running, scan.reload]);

  if (!current) return null;
  const cancel = async () => {
    setBusy(true);
    try { await api(`/organizations/${current.id}/scans/${id}/cancel`, { method: "POST" }); toast.success(t("scan.cancelled")); scan.reload(); }
    catch (e) { toast.error((e as Error).message); } finally { setBusy(false); }
  };
  const s = scan.data;

  return (
    <>
      <Link href="/scans" className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted hover:text-fg"><ArrowLeft className="h-4 w-4" aria-hidden /> {t("scan.back")}</Link>
      {scan.loading && !s ? <div className="space-y-4"><Skeleton className="h-10 w-72" /><Skeleton className="h-64" /></div>
        : scan.error || !s ? <Card><ErrorState title={t("err.title")} message={scan.error ?? undefined} onRetry={scan.reload} retryLabel={t("common.retry")} /></Card>
        : <>
          <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">{t("scan.title")} · <time dateTime={s.created_at}>{formatDate(s.created_at, locale, current.timezone)}</time></h1>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <ScanStatusBadge status={s.status} /><Badge>{t(`scan.profile.${s.profile}`)}</Badge>
                {["completed", "partial"].includes(s.status) && SEVERITIES.filter((v) => (s.summary[v] ?? 0) > 0).map((v) => (
                  <span key={v} className="flex items-center gap-1 text-xs"><span className={`h-2 w-2 rounded-full ${SEV_DOT[v]}`} aria-hidden />{s.summary[v]} {t(`sev.${v}`)}</span>))}
              </div>
            </div>
            {running && atLeast(current.role ?? undefined, "analyst") && <Button variant="secondary" loading={busy} onClick={cancel}>{t("scan.cancel")}</Button>}
          </div>
          {running && <Card className="mb-4"><CardBody className="flex items-center gap-3 text-sm text-muted" role="status">
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> {t("scan.autoRefresh")}</CardBody></Card>}
          {s.error && !running && <p className="mb-4 text-sm text-muted" role="status">{s.error}</p>}
          <div className="space-y-4">{s.targets?.map((tg) => <TargetCard key={tg.id} target={tg} tz={current.timezone} locale={locale} />)}</div>
        </>}
    </>
  );
}
