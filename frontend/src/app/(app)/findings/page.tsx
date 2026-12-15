"use client";
import { ShieldCheck, Search, X } from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { FindingStatusBadge, SeverityBadge } from "@/components/findings/badges";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/states";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { SEVERITIES, type FindingList } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { useDebounce } from "@/lib/use-debounce";
import { formatDate } from "@/lib/utils";

const PAGE = 25;

function FindingsInner() {
  const { t, locale } = useI18n();
  const { current } = useOrg();
  const router = useSearchParams();
  const [assetId, setAssetId] = useState(router.get("asset_id") ?? "");
  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("active");
  const [category, setCategory] = useState("");
  const [offset, setOffset] = useState(0);
  const dq = useDebounce(q.trim());
  const reset = (fn: () => void) => { fn(); setOffset(0); };

  const p = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
  if (dq) p.set("q", dq);
  if (severity) p.set("severity", severity);
  if (status) p.set("status", status);
  if (category) p.set("category", category);
  if (assetId) p.set("asset_id", assetId);
  const list = useApi<FindingList>(current ? `/organizations/${current.id}/findings?${p}` : null);
  if (!current) return null;
  const total = list.data?.total ?? 0;
  const filtered = !!(dq || severity || category || assetId || status !== "active");

  return (
    <>
      <PageHeader title={t("finding.title")} />
      <div className="mb-4 flex flex-wrap gap-2">
        <div className="relative min-w-52 flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted" aria-hidden />
          <Input value={q} onChange={(e) => reset(() => setQ(e.target.value))} placeholder={t("finding.search")} aria-label={t("finding.search")} className="pl-8" />
        </div>
        <Select aria-label={t("finding.severity")} className="w-44" value={severity} onChange={(e) => reset(() => setSeverity(e.target.value))}>
          <option value="">{t("finding.allSeverities")}</option>{SEVERITIES.map((s) => <option key={s} value={s}>{t(`sev.${s}`)}</option>)}</Select>
        <Select aria-label={t("finding.status")} className="w-48" value={status} onChange={(e) => reset(() => setStatus(e.target.value))}>
          <option value="active">{t("finding.toHandle")}</option><option value="">{t("finding.allStatuses")}</option>
          {(["open", "in_progress", "resolved", "accepted_risk", "false_positive"] as const).map((s) => <option key={s} value={s}>{t(`fstatus.${s}`)}</option>)}</Select>
        <Select aria-label={t("finding.category")} className="w-44" value={category} onChange={(e) => reset(() => setCategory(e.target.value))}>
          <option value="">{t("finding.allCategories")}</option>{(["dns", "tls", "ports"] as const).map((c) => <option key={c} value={c}>{t(`cat.${c}`)}</option>)}</Select>
      </div>
      {assetId && <div className="mb-3"><Badge>{list.data?.items[0]?.asset_value ?? "…"}
        <button onClick={() => reset(() => setAssetId(""))} className="ml-1.5" aria-label={t("common.cancel")}><X className="h-3 w-3" aria-hidden /></button></Badge></div>}

      <Card>
        {list.loading && !list.data ? <div className="space-y-3 p-5"><Skeleton className="h-10" /><Skeleton className="h-10" /><Skeleton className="h-10" /></div>
          : list.error ? <ErrorState title={t("err.title")} message={list.error} onRetry={list.reload} retryLabel={t("common.retry")} />
          : !list.data?.items.length ? (filtered ? <EmptyState icon={Search} title={t("common.noResults")} />
              : <EmptyState icon={ShieldCheck} title={t("finding.empty")} body={t("finding.emptyBody")} action={<Link href="/scans" className="text-sm text-brand hover:underline">{t("dash.runScan")}</Link>} />)
          : <>
              <div className="overflow-x-auto"><table className="w-full text-sm">
                <thead><tr className="border-b border-line text-left text-xs text-muted">
                  <th className="px-5 py-3 font-medium">{t("finding.severity")}</th><th className="px-5 py-3 font-medium">{t("finding.title")}</th>
                  <th className="hidden px-5 py-3 font-medium md:table-cell">{t("asset.title")}</th><th className="px-5 py-3 font-medium">{t("finding.status")}</th>
                  <th className="hidden px-5 py-3 font-medium lg:table-cell">{t("finding.lastSeen")}</th></tr></thead>
                <tbody className="divide-y divide-line">
                  {list.data.items.map((f) => (
                    <tr key={f.id} className="hover:bg-raised/40">
                      <td className="px-5 py-3"><SeverityBadge severity={f.severity} /></td>
                      <td className="px-5 py-3"><Link href={`/findings/${f.id}`} className="font-medium hover:text-brand">{f.title}</Link>
                        <div className="font-mono text-xs text-muted">{f.ref}{f.confidence === "likely" && <span className="ml-2 font-sans">· {t("conf.likely")}</span>}</div></td>
                      <td className="hidden px-5 py-3 text-muted md:table-cell">{f.asset_value}</td>
                      <td className="px-5 py-3"><FindingStatusBadge status={f.status} /></td>
                      <td className="hidden px-5 py-3 text-muted lg:table-cell">{formatDate(f.last_seen_at, locale, current.timezone)}</td>
                    </tr>))}
                </tbody></table></div>
              <div className="flex items-center justify-between border-t border-line px-5 py-3 text-sm text-muted">
                <span>{offset + 1}–{Math.min(offset + PAGE, total)} {t("asset.of")} {total}</span>
                <div className="flex gap-2">
                  <Button variant="secondary" size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>{t("page.prev")}</Button>
                  <Button variant="secondary" size="sm" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>{t("page.next")}</Button>
                </div></div>
            </>}
      </Card>
    </>
  );
}

export default function FindingsPage() { return <Suspense><FindingsInner /></Suspense>; }
