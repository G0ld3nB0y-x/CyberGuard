"use client";
import { zodResolver } from "@hookform/resolvers/zod";
import { Globe, Plus, Search } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";
import { FormError } from "@/components/auth-card";
import { AuthBadge } from "@/components/assets/auth-badge";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input, Select } from "@/components/ui/input";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { makeSchemas } from "@/lib/schemas";
import { ASSET_TYPES, atLeast, type Asset, type AssetList, type AssetSummary } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { useDebounce } from "@/lib/use-debounce";
import { formatDate } from "@/lib/utils";

const PAGE = 25;

export default function AssetsPage() {
  const { t, locale } = useI18n();
  const { current } = useOrg();
  const router = useRouter();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [state, setState] = useState("");
  const [group, setGroup] = useState("");
  const [offset, setOffset] = useState(0);
  const [adding, setAdding] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const dq = useDebounce(q.trim());

  const base = current ? `/organizations/${current.id}` : null;
  const canAdd = atLeast(current?.role ?? undefined, "analyst");
  const params = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
  if (dq) params.set("q", dq);
  if (type) params.set("type", type);
  if (state) params.set("state", state);
  if (group) params.set("group", group);
  const list = useApi<AssetList>(base ? `${base}/assets?${params}` : null);
  const summary = useApi<AssetSummary>(base ? `${base}/assets/summary` : null);

  const schema = useMemo(() => makeSchemas(t).asset, [t]);
  const form = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema), defaultValues: { type: "domain", value: "", label: "", group_name: "" },
  });
  const formType = form.watch("type");

  if (!current) return null;
  const filtered = !!(dq || type || state || group);
  const reset = (fn: () => void) => { fn(); setOffset(0); };
  const total = list.data?.total ?? 0;

  const create = form.handleSubmit(async (v) => {
    setFormError(null);
    try {
      const a = await api<Asset>(`${base}/assets`, { method: "POST", body: {
        type: v.type, value: v.value, label: v.label || undefined, group_name: v.group_name || undefined } });
      toast.success(t("asset.added")); form.reset(); setAdding(false);
      router.push(`/assets/${a.id}`);
    } catch (e) { setFormError((e as Error).message); }
  });

  return (
    <>
      <PageHeader title={t("asset.title")} actions={canAdd && (
        <Button onClick={() => setAdding(true)}><Plus className="h-4 w-4" aria-hidden /> {t("asset.add")}</Button>)} />

      <div className="mb-4 flex flex-wrap gap-2">
        <div className="relative min-w-52 flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted" aria-hidden />
          <Input value={q} onChange={(e) => reset(() => setQ(e.target.value))} placeholder={t("asset.search")}
            aria-label={t("asset.search")} className="pl-8" />
        </div>
        <Select aria-label={t("asset.type")} className="w-44" value={type} onChange={(e) => reset(() => setType(e.target.value))}>
          <option value="">{t("asset.allTypes")}</option>
          {ASSET_TYPES.map((x) => <option key={x} value={x}>{t(`asset.type.${x}`)}</option>)}
        </Select>
        <Select aria-label={t("asset.verification")} className="w-52" value={state} onChange={(e) => reset(() => setState(e.target.value))}>
          <option value="">{t("asset.allStates")}</option>
          {(["verified", "pending", "expired", "unverified"] as const).map((x) => <option key={x} value={x}>{t(`state.${x}`)}</option>)}
        </Select>
        {!!summary.data?.groups.length && (
          <Select aria-label={t("asset.group")} className="w-44" value={group} onChange={(e) => reset(() => setGroup(e.target.value))}>
            <option value="">{t("asset.allGroups")}</option>
            {summary.data.groups.map((g) => <option key={g}>{g}</option>)}
          </Select>)}
      </div>

      <Card>
        {list.loading && !list.data ? <div className="space-y-3 p-5"><Skeleton className="h-10" /><Skeleton className="h-10" /><Skeleton className="h-10" /></div>
          : list.error ? <ErrorState title={t("err.title")} message={list.error} onRetry={list.reload} retryLabel={t("common.retry")} />
          : !list.data?.items.length ? (filtered
              ? <EmptyState icon={Search} title={t("common.noResults")} />
              : <EmptyState icon={Globe} title={t("asset.empty")} body={t("asset.emptyBody")}
                  action={canAdd && <Button onClick={() => setAdding(true)}><Plus className="h-4 w-4" aria-hidden /> {t("asset.add")}</Button>} />)
          : <>
              <div className="overflow-x-auto"><table className="w-full text-sm">
                <thead><tr className="border-b border-line text-left text-xs text-muted">
                  <th className="px-5 py-3 font-medium">{t("asset.value")}</th><th className="px-5 py-3 font-medium">{t("asset.type")}</th>
                  <th className="hidden px-5 py-3 font-medium md:table-cell">{t("asset.group")}</th>
                  <th className="px-5 py-3 font-medium">{t("asset.verification")}</th>
                  <th className="hidden px-5 py-3 font-medium lg:table-cell">{t("asset.createdAt")}</th></tr></thead>
                <tbody className="divide-y divide-line">
                  {list.data.items.map((a) => (
                    <tr key={a.id} className="hover:bg-raised/40">
                      <td className="px-5 py-3"><Link href={`/assets/${a.id}`} className="font-medium text-fg hover:text-brand">{a.value}</Link>
                        {a.label && <div className="text-xs text-muted">{a.label}</div>}</td>
                      <td className="px-5 py-3"><Badge>{t(`asset.type.${a.type}`)}</Badge></td>
                      <td className="hidden px-5 py-3 text-muted md:table-cell">{a.group_name ?? "—"}</td>
                      <td className="px-5 py-3"><AuthBadge auth={a.authorization} /></td>
                      <td className="hidden px-5 py-3 text-muted lg:table-cell">{formatDate(a.created_at, locale, current.timezone)}</td>
                    </tr>))}
                </tbody></table></div>
              <div className="flex items-center justify-between border-t border-line px-5 py-3 text-sm text-muted">
                <span>{offset + 1}–{Math.min(offset + PAGE, total)} {t("asset.of")} {total}</span>
                <div className="flex gap-2">
                  <Button variant="secondary" size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>{t("page.prev")}</Button>
                  <Button variant="secondary" size="sm" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>{t("page.next")}</Button>
                </div>
              </div>
            </>}
      </Card>

      <Dialog open={adding} onOpenChange={(o) => { setAdding(o); if (!o) setFormError(null); }} title={t("asset.add")} description={t("asset.addHint")}>
        <form onSubmit={create} className="space-y-4" noValidate>
          <FormError message={formError} />
          <Field label={t("asset.type")}>{(a) => (
            <Select {...a} {...form.register("type")}>{ASSET_TYPES.map((x) => <option key={x} value={x}>{t(`asset.type.${x}`)}</option>)}</Select>)}</Field>
          <Field label={t("asset.value")} error={form.formState.errors.value?.message}>
            {(a) => <Input {...a} placeholder={t(`asset.ph.${formType}`)} autoComplete="off" {...form.register("value")} />}</Field>
          <Field label={t("asset.label")}>{(a) => <Input {...a} {...form.register("label")} />}</Field>
          <Field label={t("asset.group")}>{(a) => (
            <><Input {...a} list="asset-groups" {...form.register("group_name")} />
              <datalist id="asset-groups">{summary.data?.groups.map((g) => <option key={g} value={g} />)}</datalist></>)}</Field>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="ghost" onClick={() => setAdding(false)}>{t("common.cancel")}</Button>
            <Button type="submit" loading={form.formState.isSubmitting}>{t("asset.add")}</Button>
          </div>
        </form>
      </Dialog>
    </>
  );
}
