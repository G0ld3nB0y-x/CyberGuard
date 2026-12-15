"use client";
import { ArrowLeft, Radar, ShieldAlert, Trash2 } from "lucide-react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useState } from "react";
import { AuthorizationPanel } from "@/components/assets/authorization-panel";
import { AuthBadge } from "@/components/assets/auth-badge";
import { FindingStatusBadge, SeverityBadge } from "@/components/findings/badges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input } from "@/components/ui/input";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api } from "@/lib/api";
import { auditLabel } from "@/lib/audit-labels";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { atLeast, type Asset, type FindingList, type HistoryEntry } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { formatDate } from "@/lib/utils";

function InfoForm({ asset, path, canEdit, onSaved }: { asset: Asset; path: string; canEdit: boolean; onSaved: () => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const [label, setLabel] = useState(asset.label ?? "");
  const [group, setGroup] = useState(asset.group_name ?? "");
  const [notes, setNotes] = useState(asset.notes ?? "");
  const [busy, setBusy] = useState(false);
  const save = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true);
    try { await api(path, { method: "PATCH", body: { label, group_name: group, notes } }); toast.success(t("common.saved")); onSaved(); }
    catch (err) { toast.error((err as Error).message); } finally { setBusy(false); }
  };
  return (
    <form onSubmit={save} className="space-y-4">
      <fieldset disabled={!canEdit} className="space-y-4">
        <Field label={t("asset.label")}>{(a) => <Input {...a} value={label} onChange={(e) => setLabel(e.target.value)} maxLength={200} />}</Field>
        <Field label={t("asset.group")}>{(a) => <Input {...a} value={group} onChange={(e) => setGroup(e.target.value)} maxLength={100} />}</Field>
        <Field label={t("asset.notes")}>{(a) => (
          <textarea {...a} value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} maxLength={2000}
            className="w-full rounded-md border border-line bg-bg px-3 py-2 text-sm disabled:opacity-60" />)}</Field>
      </fieldset>
      {canEdit && <Button type="submit" loading={busy}>{t("common.save")}</Button>}
    </form>
  );
}

export default function AssetDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { t, locale } = useI18n();
  const { current } = useOrg();
  const router = useRouter();
  const toast = useToast();
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [busy, setBusy] = useState(false);
  const path = current ? `/organizations/${current.id}/assets/${id}` : null;
  const asset = useApi<Asset>(path);
  const history = useApi<HistoryEntry[]>(path ? `${path}/history` : null);
  const findings = useApi<FindingList>(current ? `/organizations/${current.id}/findings?asset_id=${id}&status=active&limit=5` : null);
  if (!current) return null;
  const role = current.role;

  const remove = async () => {
    setBusy(true);
    try { await api(path!, { method: "DELETE" }); toast.success(t("asset.deleted")); router.replace("/assets"); }
    catch (e) { toast.error((e as Error).message); setBusy(false); }
  };
  const changed = () => { asset.reload(); history.reload(); };

  return (
    <>
      <Link href="/assets" className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted hover:text-fg">
        <ArrowLeft className="h-4 w-4" aria-hidden /> {t("asset.back")}
      </Link>
      {asset.loading && !asset.data ? <div className="space-y-4"><Skeleton className="h-10 w-72" /><Skeleton className="h-64" /></div>
        : asset.error || !asset.data ? <Card><ErrorState title={t("err.title")} message={asset.error ?? undefined} onRetry={asset.reload} retryLabel={t("common.retry")} /></Card>
        : <>
          <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <h1 className="break-all text-xl font-semibold tracking-tight">{asset.data.value}</h1>
              <div className="mt-2 flex items-center gap-2"><Badge>{t(`asset.type.${asset.data.type}`)}</Badge><AuthBadge auth={asset.data.authorization} /></div>
            </div>
            {atLeast(role ?? undefined, "admin") && (
              <Button variant="secondary" onClick={() => setConfirmDelete(true)}><Trash2 className="h-4 w-4" aria-hidden /> {t("asset.delete")}</Button>)}
          </div>

          <div className="grid gap-4 lg:grid-cols-5">
            <div className="space-y-4 lg:col-span-3">
              <AuthorizationPanel asset={asset.data} orgId={current.id} role={role} timezone={current.timezone} onChanged={changed} />
            </div>
            <div className="space-y-4 lg:col-span-2">
              <Card><CardHeader><CardTitle>{t("asset.info")}</CardTitle></CardHeader>
                <CardBody><InfoForm key={asset.data.updated_at} asset={asset.data} path={path!} canEdit={atLeast(role ?? undefined, "analyst")} onSaved={changed} /></CardBody></Card>
              <Card><CardHeader><CardTitle>{t("asset.findings")}</CardTitle>
                  {atLeast(role ?? undefined, "analyst") && asset.data.authorization.state === "verified" &&
                    <Link href={`/scans?asset=${asset.data.id}`} className="inline-flex items-center gap-1.5 text-sm text-brand hover:underline"><Radar className="h-4 w-4" aria-hidden /> {t("asset.analyze")}</Link>}</CardHeader>
                {!findings.data?.items.length ? <EmptyState icon={ShieldAlert} title={t("asset.noFindingsYet")} body={t("asset.findingsHelp")} />
                  : <><ul className="divide-y divide-line">{findings.data.items.map((f) => (
                      <li key={f.id} className="flex items-center justify-between gap-3 px-5 py-2.5 text-sm">
                        <Link href={`/findings/${f.id}`} className="min-w-0 truncate hover:text-brand">{f.title}</Link>
                        <span className="flex shrink-0 gap-2"><SeverityBadge severity={f.severity} /><FindingStatusBadge status={f.status} /></span>
                      </li>))}</ul>
                    <div className="border-t border-line px-5 py-2.5 text-sm"><Link href={`/findings?asset_id=${asset.data.id}`} className="text-brand hover:underline">{t("asset.seeAll")} ({findings.data.total})</Link></div></>}
              </Card>
              <Card><CardHeader><CardTitle>{t("asset.history")}</CardTitle></CardHeader>
                {!history.data?.length ? <p className="p-5 text-sm text-muted">{t("asset.historyEmpty")}</p>
                  : <ul className="divide-y divide-line">{history.data.map((h) => (
                      <li key={h.id} className="flex items-center justify-between gap-3 px-5 py-2.5 text-sm">
                        <span>{auditLabel(h.action, locale)}</span>
                        <time className="shrink-0 text-xs text-muted" dateTime={h.created_at}>{formatDate(h.created_at, locale, current.timezone)}</time>
                      </li>))}</ul>}
              </Card>
            </div>
          </div>

          <Dialog open={confirmDelete} onOpenChange={setConfirmDelete} title={t("asset.deleteTitle")} description={t("asset.deleteBody")}>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="ghost" onClick={() => setConfirmDelete(false)}>{t("common.cancel")}</Button>
              <Button variant="danger" loading={busy} onClick={remove}>{t("asset.delete")}</Button>
            </div>
          </Dialog>
        </>}
    </>
  );
}
