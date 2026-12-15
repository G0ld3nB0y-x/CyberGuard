"use client";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { FormError } from "@/components/auth-card";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Field, Select } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import type { AssetList, Profile, Scan } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import Link from "next/link";

const RANK: Record<Profile, number> = { light: 1, standard: 2, advanced: 3 };
const PROFILES: Profile[] = ["light", "standard", "advanced"];

export function LaunchScanDialog({ orgId, open, onOpenChange, preselect }: {
  orgId: string; open: boolean; onOpenChange: (o: boolean) => void; preselect?: string | null;
}) {
  const { t } = useI18n();
  const router = useRouter();
  const toast = useToast();
  const assets = useApi<AssetList>(open ? `/organizations/${orgId}/assets?state=verified&limit=100` : null);
  const [selected, setSelected] = useState<string[]>([]);
  const [profile, setProfile] = useState<Profile>("standard");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => { if (open && preselect) setSelected([preselect]); }, [open, preselect]);

  const items = assets.data?.items ?? [];
  const cap = useMemo<Profile>(() => {
    const caps = items.filter((a) => selected.includes(a.id)).map((a) => a.authorization.scope?.max_profile ?? "standard");
    return caps.reduce<Profile>((min, c) => (RANK[c] < RANK[min] ? c : min), "advanced");
  }, [items, selected]);
  const effective = RANK[profile] > RANK[cap] ? cap : profile;

  const toggle = (id: string) => setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  const start = async () => {
    setBusy(true); setError(null);
    try {
      const scan = await api<Scan>(`/organizations/${orgId}/scans`, { method: "POST", body: { asset_ids: selected, profile: effective } });
      toast.success(t("scan.started")); onOpenChange(false); router.push(`/scans/${scan.id}`);
    } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title={t("scan.launch")} description={t("scan.launchHint")}>
      <div className="space-y-4">
        <FormError message={error} />
        {assets.loading && !assets.data ? <Skeleton className="h-24" />
          : !items.length ? (
            <div className="rounded-md border border-line bg-bg p-4 text-sm">
              <p className="font-medium">{t("scan.noVerified")}</p>
              <p className="mt-1 text-muted">{t("scan.noVerifiedBody")}</p>
              <Link href="/assets" className="mt-2 inline-block text-brand hover:underline">{t("asset.title")}</Link>
            </div>)
          : <fieldset>
              <legend className="mb-2 text-sm font-medium">{t("scan.selectAssets")}</legend>
              <ul className="max-h-48 space-y-1 overflow-y-auto rounded-md border border-line p-1">
                {items.map((a) => (
                  <li key={a.id}><label className="flex cursor-pointer items-center gap-2 rounded-sm px-2 py-1.5 text-sm hover:bg-raised">
                    <input type="checkbox" checked={selected.includes(a.id)} onChange={() => toggle(a.id)} className="h-4 w-4 accent-[#10b981]" />
                    <span className="min-w-0 flex-1 truncate">{a.value}</span>
                    <span className="text-xs text-muted">{t(`asset.type.${a.type}`)}</span>
                  </label></li>))}
              </ul>
            </fieldset>}
        <Field label={t("scan.profile")} hint={t(`scan.profileHelp.${effective}`)}>
          {(a) => (
            <Select {...a} value={effective} onChange={(e) => setProfile(e.target.value as Profile)}>
              {PROFILES.map((p) => <option key={p} value={p} disabled={RANK[p] > RANK[cap]}>{t(`scan.profile.${p}`)}</option>)}
            </Select>)}
        </Field>
        {effective !== profile && <p className="text-xs text-warn">{t("scan.capped")}</p>}
        <p className="text-xs text-muted">{t("scan.portsNote")}</p>
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="ghost" onClick={() => onOpenChange(false)}>{t("common.cancel")}</Button>
          <Button onClick={start} loading={busy} disabled={!selected.length}>{t("scan.start")}</Button>
        </div>
      </div>
    </Dialog>
  );
}
