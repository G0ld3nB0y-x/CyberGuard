"use client";
import { Download, FileText, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { FormError } from "@/components/auth-card";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input, Select } from "@/components/ui/input";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, apiDownload, saveBlob } from "@/lib/api";
import { useI18n, type Locale } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { atLeast, type AssetList, type Report, type ReportList } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { formatDate } from "@/lib/utils";

const PAGE = 20;
const kb = (n: number) => (n >= 1_000_000 ? `${(n / 1_000_000).toFixed(1)} Mo` : `${Math.max(1, Math.round(n / 1000))} Ko`);

export default function ReportsPage() {
  const { t, locale } = useI18n();
  const { current } = useOrg();
  const toast = useToast();
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState(false);
  const [toDelete, setToDelete] = useState<Report | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [lang, setLang] = useState<Locale>(locale);
  const [scope, setScope] = useState<"all" | "some">("all");
  const [selected, setSelected] = useState<string[]>([]);
  const [evidence, setEvidence] = useState(true);

  const base = current ? `/organizations/${current.id}` : null;
  const list = useApi<ReportList>(base ? `${base}/reports?limit=${PAGE}&offset=${offset}` : null);
  const assets = useApi<AssetList>(open && scope === "some" && base ? `${base}/assets?limit=100` : null);
  if (!current) return null;
  const canCreate = atLeast(current.role ?? undefined, "analyst");
  const canDelete = atLeast(current.role ?? undefined, "admin");
  const total = list.data?.total ?? 0;

  const generate = async () => {
    if (scope === "some" && !selected.length) { setError(t("rep.pickAsset")); return; }
    setBusy(true); setError(null);
    try {
      await api(`${base}/reports`, { method: "POST", body: {
        title: title.trim() || undefined, language: lang, include_evidence: evidence, asset_ids: scope === "some" ? selected : undefined } });
      toast.success(t("rep.generated")); setOpen(false); setTitle(""); setOffset(0); list.reload();
    } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  const download = async (r: Report) => {
    try { const { blob, filename } = await apiDownload(`${base}/reports/${r.id}/download`); saveBlob(blob, filename); }
    catch (e) { toast.error((e as Error).message); }
  };
  const remove = async () => {
    if (!toDelete) return;
    setBusy(true);
    try { await api(`${base}/reports/${toDelete.id}`, { method: "DELETE" }); toast.success(t("rep.deleted")); setToDelete(null); list.reload(); }
    catch (e) { toast.error((e as Error).message); } finally { setBusy(false); }
  };
  const newBtn = canCreate && <Button onClick={() => { setError(null); setOpen(true); }}><Plus className="h-4 w-4" aria-hidden /> {t("rep.generate")}</Button>;

  return (
    <>
      <PageHeader title={t("rep.title")} actions={newBtn} />
      <p className="mb-4 text-sm text-muted">{t("rep.disclaimer")}</p>
      <Card>
        {list.loading && !list.data ? <div className="space-y-3 p-5"><Skeleton className="h-10" /><Skeleton className="h-10" /></div>
          : list.error ? <ErrorState title={t("err.title")} message={list.error} onRetry={list.reload} retryLabel={t("common.retry")} />
          : !list.data?.items.length ? <EmptyState icon={FileText} title={t("rep.empty")} body={t("rep.emptyBody")} action={newBtn || undefined} />
          : <>
              <div className="overflow-x-auto"><table className="w-full text-sm">
                <thead><tr className="border-b border-line text-left text-xs text-muted">
                  <th className="px-5 py-3 font-medium">{t("rep.title")}</th><th className="px-5 py-3 font-medium">{t("rep.created")}</th>
                  <th className="px-5 py-3 font-medium">{t("dash.score")}</th><th className="hidden px-5 py-3 font-medium md:table-cell">{t("rep.size")}</th>
                  <th className="px-5 py-3 text-right font-medium"><span className="sr-only">{t("common.actions")}</span></th></tr></thead>
                <tbody className="divide-y divide-line">
                  {list.data.items.map((r) => (
                    <tr key={r.id}>
                      <td className="px-5 py-3"><div className="font-medium">{r.title}</div>
                        <div className="mt-0.5 flex items-center gap-2 text-xs text-muted"><Badge>{r.language.toUpperCase()}</Badge>
                          {r.sha256 && <span title={`${t("rep.hash")} : ${r.sha256}`} className="font-mono">{r.sha256.slice(0, 10)}…</span>}</div></td>
                      <td className="whitespace-nowrap px-5 py-3 text-muted">{formatDate(r.created_at, locale, current.timezone)}</td>
                      <td className="px-5 py-3 tabular-nums">{r.score ?? "—"}</td>
                      <td className="hidden px-5 py-3 text-muted md:table-cell">{kb(r.size_bytes)}</td>
                      <td className="px-5 py-3"><div className="flex justify-end gap-1">
                        <Button variant="secondary" size="sm" onClick={() => download(r)} aria-label={`${t("rep.download")} ${r.title}`}><Download className="h-4 w-4" aria-hidden /> {t("rep.download")}</Button>
                        {canDelete && <Button variant="ghost" size="icon" onClick={() => setToDelete(r)} aria-label={`${t("rep.delete")} ${r.title}`}><Trash2 className="h-4 w-4" aria-hidden /></Button>}
                      </div></td>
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

      <Dialog open={open} onOpenChange={setOpen} title={t("rep.generate")} description={t("rep.disclaimer")}>
        <div className="space-y-4">
          <FormError message={error} />
          <Field label={t("rep.name")}>{(a) => <Input {...a} value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} />}</Field>
          <Field label={t("rep.language")}>{(a) => (
            <Select {...a} value={lang} onChange={(e) => setLang(e.target.value as Locale)}><option value="fr">Français</option><option value="en">English</option></Select>)}</Field>
          <Field label={t("rep.scope")}>{(a) => (
            <Select {...a} value={scope} onChange={(e) => setScope(e.target.value as "all" | "some")}>
              <option value="all">{t("rep.scopeAll")}</option><option value="some">{t("rep.scopeSome")}</option></Select>)}</Field>
          {scope === "some" && (
            <ul className="max-h-40 space-y-1 overflow-y-auto rounded-md border border-line p-1" aria-label={t("rep.scopeSome")}>
              {(assets.data?.items ?? []).map((a) => (
                <li key={a.id}><label className="flex cursor-pointer items-center gap-2 rounded-sm px-2 py-1.5 text-sm hover:bg-raised">
                  <input type="checkbox" className="h-4 w-4 accent-[#10b981]" checked={selected.includes(a.id)}
                    onChange={() => setSelected((s) => (s.includes(a.id) ? s.filter((x) => x !== a.id) : [...s, a.id]))} />{a.value}</label></li>))}
            </ul>)}
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" className="h-4 w-4 accent-[#10b981]" checked={evidence} onChange={(e) => setEvidence(e.target.checked)} />{t("rep.evidence")}</label>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="ghost" onClick={() => setOpen(false)}>{t("common.cancel")}</Button>
            <Button onClick={generate} loading={busy}>{t("rep.generate")}</Button>
          </div>
        </div>
      </Dialog>

      <Dialog open={!!toDelete} onOpenChange={(o) => !o && setToDelete(null)} title={t("rep.deleteTitle")} description={toDelete ? `${toDelete.title} — ${t("rep.deleteBody")}` : undefined}>
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="ghost" onClick={() => setToDelete(null)}>{t("common.cancel")}</Button>
          <Button variant="danger" loading={busy} onClick={remove}>{t("rep.delete")}</Button>
        </div>
      </Dialog>
    </>
  );
}
