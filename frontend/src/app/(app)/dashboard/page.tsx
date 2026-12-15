"use client";
import { ActivityIcon, Building2, CheckCircle2, Circle, Plus } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { SEV_DOT } from "@/components/findings/badges";
import { PageHeader } from "@/components/page-header";
import { ActionsCard } from "@/components/dashboard/actions-card";
import { ScoreHistoryChart, WeeklyChart } from "@/components/dashboard/charts";
import { ScoreCard } from "@/components/dashboard/score-card";
import { CreateOrgDialog } from "@/components/shell/create-org-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/states";
import { auditLabel } from "@/lib/audit-labels";
import { useAuth } from "@/lib/auth";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { atLeast, type AssetSummary, type AuditEntry, type Member, type Overview, type SecuritySummary } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { formatDate } from "@/lib/utils";

const DASH_SEVERITIES = ["critical", "high", "medium", "low"] as const;

export default function DashboardPage() {
  const { t, locale } = useI18n();
  const { user } = useAuth();
  const { current, loading: orgLoading, error: orgError, reload } = useOrg();
  const [creating, setCreating] = useState(false);
  const isAdmin = atLeast(current?.role ?? undefined, "admin");
  const members = useApi<Member[]>(current ? `/organizations/${current.id}/members` : null);
  const summary = useApi<AssetSummary>(current ? `/organizations/${current.id}/assets/summary` : null);
  const overview = useApi<Overview>(current ? `/organizations/${current.id}/security/overview` : null);
  const sec = useApi<SecuritySummary>(current ? `/organizations/${current.id}/security/summary` : null);
  const audit = useApi<AuditEntry[]>(current && isAdmin ? `/organizations/${current.id}/audit-logs?limit=8` : null);

  if (orgLoading) return <div className="space-y-4"><Skeleton className="h-8 w-48" /><Skeleton className="h-56" /></div>;
  if (orgError) return <Card><ErrorState title={t("err.title")} message={orgError} onRetry={reload} retryLabel={t("common.retry")} /></Card>;

  if (!current) {
    return (
      <>
        <PageHeader title={t("dash.title")} />
        <Card><EmptyState icon={Building2} title={t("dash.noOrgTitle")} body={t("dash.noOrgBody")}
          action={<Button onClick={() => setCreating(true)}><Plus className="h-4 w-4" aria-hidden /> {t("org.create")}</Button>} /></Card>
        <CreateOrgDialog open={creating} onOpenChange={setCreating} />
      </>
    );
  }

  const steps = [
    { done: !!user?.email_verified, label: t("dash.step.email") },
    { done: true, label: t("dash.step.org") },
    { done: (members.data?.length ?? 0) > 1, label: t("dash.step.team"), href: "/members" },
    { done: (summary.data?.verified ?? 0) > 0, label: t("dash.step.asset"), href: "/assets" },
  ];

  return (
    <>
      <PageHeader title={t("dash.title")} actions={<Badge tone="brand">{t(`role.${current.role ?? "viewer"}`)}</Badge>} />
      <div className="grid gap-4 lg:grid-cols-3">
        <ScoreCard score={overview.data?.score ?? null} />

        <Card className="lg:col-span-2">
          <CardHeader><CardTitle>{t("dash.vulns")}</CardTitle>
            {!sec.data?.scans_total ? <Badge>{t("dash.vulnsEmpty")}</Badge>
              : sec.data.open_total === 0 ? <Badge tone="brand">{t("dash.vulnsOk")}</Badge>
              : <Badge tone="warn">{sec.data.open_total} {t("dash.openFindings")}</Badge>}</CardHeader>
          <CardBody>
            <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
              {DASH_SEVERITIES.map((k) => (
                <div key={k}>
                  <dt className="flex items-center gap-2 text-xs text-muted"><span className={`h-2 w-2 rounded-full ${SEV_DOT[k]}`} aria-hidden />{t(`sev.${k}`)}</dt>
                  <dd className={`mt-1 text-2xl font-semibold tabular-nums ${sec.data?.scans_total ? "" : "text-muted/60"}`}>
                    {sec.data?.scans_total ? sec.data.open_by_severity[k] : "—"}</dd>
                </div>
              ))}
            </dl>
            <p className="mt-4 text-xs text-muted">{sec.data?.scans_total ? (sec.data.open_total === 0 ? t("dash.vulnsOkHelp") : "") : t("dash.vulnsHelp")}</p>
            <div className="mt-4 flex gap-4 text-sm">
              <Link href="/findings" className="text-brand hover:underline">{t("finding.title")}</Link>
              <Link href="/scans" className="text-brand hover:underline">{t("dash.runScan")}</Link>
            </div>
          </CardBody>
        </Card>

        <Card className="lg:col-span-3">
          <CardHeader><CardTitle>{t("dash.assetsCard")}</CardTitle>
            <Link href="/assets" className="text-sm text-brand hover:underline">{t("dash.manageAssets")}</Link></CardHeader>
          <CardBody>
            {summary.loading && !summary.data ? <Skeleton className="h-16" />
              : summary.error ? <ErrorState title={t("err.title")} message={summary.error} onRetry={summary.reload} retryLabel={t("common.retry")} />
              : <dl className="grid grid-cols-2 gap-4 sm:grid-cols-5">
                  {[[t("dash.domains"), summary.data?.by_type.domain], [t("dash.subdomains"), summary.data?.by_type.subdomain],
                    [t("dash.monitored"), summary.data?.verified], [t("dash.toVerify"), summary.data ? summary.data.total - summary.data.verified : undefined]].map(([label, value]) => (
                    <div key={label as string}><dt className="text-xs text-muted">{label}</dt>
                      <dd className="mt-1 text-2xl font-semibold tabular-nums">{value ?? "—"}</dd></div>))}
                  <div><dt className="text-xs text-muted">{t("dash.activeScans")}</dt>
                    <dd className="mt-1 text-2xl font-semibold tabular-nums">{sec.data?.active_scans ?? "—"}</dd>
                    {sec.data?.last_scan_at && <dd className="mt-0.5 text-xs text-muted">{t("dash.activeScansHelp")} : {formatDate(sec.data.last_scan_at, locale, current.timezone)}</dd>}</div>
                </dl>}
          </CardBody>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader><CardTitle>{t("dash.history")}</CardTitle></CardHeader>
          <CardBody><ScoreHistoryChart points={overview.data?.history ?? []} /></CardBody>
        </Card>
        <Card>
          <CardHeader><CardTitle>{t("dash.weekly")}</CardTitle></CardHeader>
          <CardBody><WeeklyChart weeks={overview.data?.weekly ?? []} /></CardBody>
        </Card>

        <div className="lg:col-span-3"><ActionsCard actions={overview.data?.actions ?? []} /></div>

        <Card>
          <CardHeader><CardTitle>{t("dash.start")}</CardTitle></CardHeader>
          <CardBody>
            <ul className="space-y-3">
              {steps.map((s) => (
                <li key={s.label} className="flex items-center gap-2.5 text-sm">
                  {s.done ? <CheckCircle2 className="h-4 w-4 shrink-0 text-brand" aria-label="OK" /> : <Circle className="h-4 w-4 shrink-0 text-muted" aria-hidden />}
                  {s.href && !s.done ? <Link href={s.href} className="text-brand hover:underline">{s.label}</Link>
                    : <span className={s.done ? "text-muted line-through" : ""}>{s.label}</span>}
                </li>
              ))}
            </ul>
          </CardBody>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader><CardTitle>{t("dash.activity")}</CardTitle></CardHeader>
          {!isAdmin ? <EmptyState icon={ActivityIcon} title={t("dash.activityAdmin")} />
            : audit.loading ? <CardBody><Skeleton className="h-24" /></CardBody>
            : audit.error ? <ErrorState title={t("err.title")} message={audit.error} onRetry={audit.reload} retryLabel={t("common.retry")} />
            : !audit.data?.length ? <EmptyState icon={ActivityIcon} title={t("dash.activityEmpty")} />
            : <ul className="divide-y divide-line">
                {audit.data.map((a) => (
                  <li key={a.id} className="flex items-center justify-between gap-3 px-5 py-3 text-sm">
                    <span>{auditLabel(a.action, locale)}</span>
                    <time className="shrink-0 text-xs text-muted" dateTime={a.created_at}>{formatDate(a.created_at, locale, current.timezone)}</time>
                  </li>))}
              </ul>}
        </Card>
      </div>
    </>
  );
}
