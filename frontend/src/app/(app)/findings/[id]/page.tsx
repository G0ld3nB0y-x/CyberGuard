"use client";
import { ArrowLeft, ExternalLink } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { FindingStatusBadge, SeverityBadge } from "@/components/findings/badges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, Select } from "@/components/ui/input";
import { ErrorState, Skeleton } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { FINDING_STATUSES, atLeast, type Finding, type FindingStatus } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { formatDate } from "@/lib/utils";

const NEEDS_NOTE: FindingStatus[] = ["accepted_risk", "false_positive"];

function StatusForm({ f, path, onSaved }: { f: Finding; path: string; onSaved: () => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const [status, setStatus] = useState<FindingStatus>(f.status);
  const [note, setNote] = useState(f.status_note ?? "");
  const [busy, setBusy] = useState(false);
  const missing = NEEDS_NOTE.includes(status) && note.trim().length < 3;
  const save = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true);
    try { await api(path, { method: "PATCH", body: { status, status_note: note } }); toast.success(t("finding.updated")); onSaved(); }
    catch (err) { toast.error((err as Error).message); } finally { setBusy(false); }
  };
  return (
    <form onSubmit={save} className="space-y-4">
      <Field label={t("finding.status")}>{(a) => (
        <Select {...a} value={status} onChange={(e) => setStatus(e.target.value as FindingStatus)}>
          {FINDING_STATUSES.map((s) => <option key={s} value={s}>{t(`fstatus.${s}`)}</option>)}</Select>)}</Field>
      <Field label={t("finding.note")} error={missing ? t("finding.noteRequired") : undefined}>{(a) => (
        <textarea {...a} value={note} onChange={(e) => setNote(e.target.value)} rows={3} maxLength={500}
          className="w-full rounded-md border border-line bg-bg px-3 py-2 text-sm aria-[invalid=true]:border-critical" />)}</Field>
      <Button type="submit" loading={busy} disabled={missing || (status === f.status && note === (f.status_note ?? ""))}>{t("common.save")}</Button>
    </form>
  );
}

export default function FindingDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { t, locale } = useI18n();
  const { current } = useOrg();
  const path = current ? `/organizations/${current.id}/findings/${id}` : null;
  const finding = useApi<Finding>(path);
  if (!current) return null;
  const f = finding.data;
  const tz = current.timezone;
  const fmt = (iso: string) => formatDate(iso, locale, tz);

  return (
    <>
      <Link href="/findings" className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted hover:text-fg"><ArrowLeft className="h-4 w-4" aria-hidden /> {t("finding.back")}</Link>
      {finding.loading && !f ? <div className="space-y-4"><Skeleton className="h-10 w-96" /><Skeleton className="h-64" /></div>
        : finding.error || !f ? <Card><ErrorState title={t("err.title")} message={finding.error ?? undefined} onRetry={finding.reload} retryLabel={t("common.retry")} /></Card>
        : <>
          <div className="mb-6">
            <h1 className="text-xl font-semibold tracking-tight">{f.title}</h1>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <SeverityBadge severity={f.severity} /><FindingStatusBadge status={f.status} />
              <Badge tone={f.confidence === "confirmed" ? "brand" : "warn"} title={t("conf.help")}>{t(`conf.${f.confidence}`)}</Badge>
              <Badge>{t(`cat.${f.category}`)}</Badge>
              <span className="font-mono text-xs text-muted">{f.ref}</span>
              <Link href={`/assets/${f.asset_id}`} className="text-sm text-brand hover:underline">{f.asset_value}</Link>
            </div>
            {f.confidence === "likely" && <p className="mt-2 text-sm text-muted">{t("conf.help")}</p>}
          </div>
          <div className="grid gap-4 lg:grid-cols-5">
            <div className="space-y-4 lg:col-span-3">
              {[["finding.description", f.description], ["finding.impact", f.impact], ["finding.remediation", f.remediation]].map(([k, v]) => (
                <Card key={k}><CardHeader><CardTitle>{t(k as "finding.impact")}</CardTitle></CardHeader><CardBody><p className="whitespace-pre-line text-sm leading-relaxed">{v}</p></CardBody></Card>))}
              {!!f.evidence && Object.keys(f.evidence).length > 0 && (
                <Card><CardHeader><CardTitle>{t("finding.evidence")}</CardTitle></CardHeader>
                  <CardBody><pre className="overflow-x-auto rounded-md border border-line bg-bg p-3 font-mono text-xs">{JSON.stringify(f.evidence, null, 2)}</pre></CardBody></Card>)}
              {!!f.references?.length && <Card><CardHeader><CardTitle>{t("finding.references")}</CardTitle></CardHeader>
                <CardBody><ul className="space-y-1 text-sm">{f.references.map((r) => (
                  <li key={r}><a href={r} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1.5 text-brand hover:underline">{r}<ExternalLink className="h-3 w-3" aria-hidden /></a></li>))}</ul></CardBody></Card>}
            </div>
            <div className="space-y-4 lg:col-span-2">
              <Card><CardHeader><CardTitle>{t("finding.updateStatus")}</CardTitle></CardHeader><CardBody>
                {atLeast(current.role ?? undefined, "analyst")
                  ? <StatusForm key={f.status + f.status_note} f={f} path={path!} onSaved={finding.reload} />
                  : <p className="text-sm text-muted">{f.status_note ?? "—"}</p>}</CardBody></Card>
              <Card><CardBody><dl className="space-y-2 text-sm">
                {[["finding.firstSeen", fmt(f.first_detected_at)], ["finding.lastSeen", fmt(f.last_seen_at)], ["finding.lastVerified", fmt(f.last_verified_at)],
                  ...(f.resolved_at ? [["finding.resolvedAt", fmt(f.resolved_at)]] : []), ["finding.occurrences", String(f.occurrences)]].map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-3"><dt className="text-muted">{t(k as "finding.firstSeen")}</dt><dd>{v}</dd></div>))}
              </dl></CardBody></Card>
            </div>
          </div>
        </>}
    </>
  );
}
