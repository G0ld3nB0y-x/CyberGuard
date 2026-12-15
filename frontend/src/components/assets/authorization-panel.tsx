"use client";
import { zodResolver } from "@hookform/resolvers/zod";
import { ShieldCheck } from "lucide-react";
import { useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";
import { FormError } from "@/components/auth-card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, Input, Select } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { makeSchemas } from "@/lib/schemas";
import { atLeast, type Asset, type Authorization, type Method, type Profile, type Role } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { cn, formatDate } from "@/lib/utils";
import { AuthBadge } from "./auth-badge";
import { CopyField } from "./copy-field";

const STATE_TONE = { verified: "brand", pending: "warn", expired: "critical", revoked: "neutral", challenge_expired: "neutral" } as const;

export function AuthorizationPanel({ asset, orgId, role, timezone, onChanged }: {
  asset: Asset; orgId: string; role: Role | null; timezone: string; onChanged: () => void;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();
  const base = `/organizations/${orgId}/assets/${asset.id}/authorizations`;
  const auths = useApi<Authorization[]>(base);
  const canManage = atLeast(role ?? undefined, "analyst");
  const isAdmin = atLeast(role ?? undefined, "admin");
  const methods: Method[] = (asset.type === "ip" ? ["http_file"] : ["dns_txt", "http_file"]).concat(isAdmin ? ["manual"] : []) as Method[];
  const [method, setMethod] = useState<Method>(methods[0]);
  const [profile, setProfile] = useState<Profile>("standard");
  const [includeSub, setIncludeSub] = useState(false);
  const [days, setDays] = useState(365);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const manualSchema = useMemo(() => makeSchemas(t).manualAuth, [t]);
  const manual = useForm<z.infer<typeof manualSchema>>({
    resolver: zodResolver(manualSchema), defaultValues: { signatory: "", reference: "", notes: "" },
  });

  const pending = auths.data?.find((a) => a.state === "pending");
  const eff = asset.authorization;
  const scope = { max_profile: profile, include_subdomains: asset.type === "domain" && includeSub };

  const refresh = () => { auths.reload(); onChanged(); };
  const run = async (fn: () => Promise<void>) => {
    setBusy(true); setError(null);
    try { await fn(); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };

  const generate = () => run(async () => {
    await api(base, { method: "POST", body: { method, scope, valid_days: days } });
    refresh();
  });
  const submitManual = manual.handleSubmit((v) => run(async () => {
    await api(base, { method: "POST", body: { method: "manual", scope, valid_days: days, manual: v } });
    manual.reset(); toast.success(t("auth.verifiedToast")); refresh();
  }));
  const check = (id: string) => run(async () => {
    const r = await api<Authorization>(`${base}/${id}/check`, { method: "POST" });
    if (r.state === "verified") toast.success(t("auth.verifiedToast")); else toast.error(r.last_error ?? t("auth.notYet"));
    refresh();
  });
  const revoke = (id: string) => run(async () => {
    await api(`${base}/${id}/revoke`, { method: "POST" }); toast.success(t("auth.revoked")); refresh();
  });

  const summary = eff.state === "verified"
    ? <>{t("auth.verifiedUntil")} <strong>{eff.expires_at ? formatDate(eff.expires_at, locale, timezone) : "—"}</strong>
        {eff.source === "inherited" && <> · {t("auth.inheritedFrom")} <strong>{eff.parent}</strong></>}
        {eff.scope && <> · {t("auth.maxProfile")}: <strong>{t(`profile.${eff.scope.max_profile}`)}</strong></>}</>
    : eff.state === "pending" ? t("auth.pendingBody") : eff.state === "expired" ? t("auth.expiredBody") : t("auth.noneBody");

  return (
    <Card>
      <CardHeader><CardTitle>{t("auth.title")}</CardTitle><AuthBadge auth={eff} /></CardHeader>
      <CardBody className="space-y-6">
        <p className="flex items-start gap-2 text-sm text-muted"><ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /><span>{summary}</span></p>
        <FormError message={error} />

        {pending?.instructions && (
          <div className="space-y-3 rounded-md border border-warn/30 bg-warn/5 p-4">
            <p className="text-sm font-medium">{t(`auth.method.${pending.method}`)}</p>
            {pending.instructions.kind === "dns_txt" ? <>
              <div className="grid gap-3 sm:grid-cols-[6rem_1fr]">
                <CopyField label={t("auth.recordType")} value={pending.instructions.record_type} />
                <CopyField label={t("auth.recordName")} value={pending.instructions.record_name} />
              </div>
              <CopyField label={t("auth.recordValue")} value={pending.instructions.record_value} />
              <p className="text-xs text-muted">{t("auth.dnsDelay")}</p>
            </> : <>
              <CopyField label={t("auth.fileUrl")} value={pending.instructions.url} />
              <CopyField label={t("auth.fileContent")} value={pending.instructions.content} />
            </>}
            {pending.challenge_expires_at && <p className="text-xs text-muted">{t("auth.challengeUntil")} {formatDate(pending.challenge_expires_at, locale, timezone)}</p>}
            {pending.last_error && <p role="alert" className="text-sm text-critical">{pending.last_error}</p>}
            {canManage && <Button onClick={() => check(pending.id)} loading={busy}>{t("auth.checkNow")}</Button>}
          </div>
        )}

        {canManage ? (
          <div className="space-y-4">
            <h3 className="text-sm font-medium">{t("auth.chooseMethod")}</h3>
            <div role="radiogroup" aria-label={t("auth.chooseMethod")} className="grid gap-2 sm:grid-cols-3">
              {methods.map((m) => (
                <label key={m} className={cn("cursor-pointer rounded-md border p-3 text-sm", method === m ? "border-brand bg-brand-soft" : "border-line hover:bg-raised")}>
                  <input type="radio" name="method" value={m} checked={method === m} onChange={() => setMethod(m)} className="sr-only" />
                  <span className="block font-medium">{t(`auth.method.${m}`)}</span>
                  <span className="mt-1 block text-xs text-muted">{t(`auth.desc.${m}`)}</span>
                </label>))}
            </div>

            <fieldset className="grid gap-3 sm:grid-cols-2">
              <legend className="sr-only">{t("auth.scope")}</legend>
              <Field label={t("auth.maxProfile")}>{(a) => (
                <Select {...a} value={profile} onChange={(e) => setProfile(e.target.value as Profile)}>
                  {(["light", "standard", "advanced"] as const).map((p) => <option key={p} value={p}>{t(`profile.${p}`)}</option>)}</Select>)}</Field>
              <Field label={t("auth.validity")}>{(a) => (
                <Select {...a} value={days} onChange={(e) => setDays(Number(e.target.value))}>
                  {[90, 180, 365, 730].map((d) => <option key={d} value={d}>{d} {t("auth.days")}</option>)}</Select>)}</Field>
              {asset.type === "domain" && (
                <label className="flex items-center gap-2 text-sm sm:col-span-2">
                  <input type="checkbox" checked={includeSub} onChange={(e) => setIncludeSub(e.target.checked)} className="h-4 w-4 accent-[#10b981]" />
                  {t("auth.includeSub")}
                </label>)}
            </fieldset>

            {method === "manual" ? (
              <form onSubmit={submitManual} className="space-y-4" noValidate>
                <Field label={t("auth.signatory")} error={manual.formState.errors.signatory?.message}>{(a) => <Input {...a} {...manual.register("signatory")} />}</Field>
                <Field label={t("auth.reference")} error={manual.formState.errors.reference?.message}>{(a) => <Input {...a} {...manual.register("reference")} />}</Field>
                <Field label={t("auth.manualNotes")}>{(a) => <Input {...a} {...manual.register("notes")} />}</Field>
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-0.5 h-4 w-4 accent-[#10b981]" {...manual.register("attestation")} />
                  <span>{t("auth.attest")}</span>
                </label>
                {manual.formState.errors.attestation && <p role="alert" className="text-xs text-critical">{manual.formState.errors.attestation.message}</p>}
                <Button type="submit" loading={busy}>{t("auth.manualSubmit")}</Button>
              </form>
            ) : (
              <Button onClick={generate} loading={busy} disabled={!!pending && pending.method === method}>{t("auth.generate")}</Button>
            )}
          </div>
        ) : <p className="text-sm text-muted">{t("auth.readOnly")}</p>}

        <div>
          <h3 className="mb-2 text-sm font-medium">{t("auth.records")}</h3>
          {auths.loading && !auths.data ? <Skeleton className="h-10" />
            : !auths.data?.length ? <p className="text-sm text-muted">—</p>
            : <ul className="divide-y divide-line rounded-md border border-line">
                {auths.data.map((a) => (
                  <li key={a.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone={STATE_TONE[a.state]}>{a.state === "revoked" || a.state === "challenge_expired" ? t(`auth.state.${a.state}`) : t(`state.${a.state}`)}</Badge>
                      <span>{t(`auth.method.${a.method}`)}</span>
                      {a.manual_reference && <span className="text-xs text-muted">· {a.manual_signatory} — {a.manual_reference}</span>}
                    </div>
                    <div className="flex items-center gap-3 text-xs text-muted">
                      <time dateTime={a.created_at}>{formatDate(a.created_at, locale, timezone)}</time>
                      {isAdmin && (a.state === "verified" || a.state === "pending") &&
                        <Button variant="ghost" size="sm" onClick={() => revoke(a.id)} disabled={busy}>{t("auth.revoke")}</Button>}
                    </div>
                  </li>))}
              </ul>}
        </div>
      </CardBody>
    </Card>
  );
}
