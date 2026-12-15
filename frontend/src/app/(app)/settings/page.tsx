"use client";
import { zodResolver } from "@hookform/resolvers/zod";
import { useMemo } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";
import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { Card, CardBody } from "@/components/ui/card";
import { Field, Input, Select } from "@/components/ui/input";
import { useToast } from "@/components/ui/toast";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { makeSchemas } from "@/lib/schemas";
import { TIMEZONES, atLeast, type Org } from "@/lib/types";

function OrgForm({ org }: { org: Org }) {
  const { t } = useI18n();
  const { reload } = useOrg();
  const toast = useToast();
  const schema = useMemo(() => makeSchemas(t).org, [t]);
  const canEdit = atLeast(org.role ?? undefined, "admin");
  const zones = TIMEZONES.includes(org.timezone) ? TIMEZONES : [org.timezone, ...TIMEZONES];
  const { register, handleSubmit, formState: { errors, isSubmitting } } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema),
    defaultValues: { name: org.name, timezone: org.timezone, default_locale: org.default_locale as "fr" | "en", currency: org.currency as "XOF" | "EUR" },
  });
  const onSubmit = handleSubmit(async (v) => {
    try { await api(`/organizations/${org.id}`, { method: "PATCH", body: v }); await reload(); toast.success(t("common.saved")); }
    catch (e) { toast.error((e as Error).message); }
  });
  return (
    <Card><CardBody>
      <form onSubmit={onSubmit} className="max-w-lg space-y-4" noValidate>
        {!canEdit && <p className="text-sm text-muted">{t("org.readOnly")}</p>}
        <fieldset disabled={!canEdit} className="space-y-4">
          <Field label={t("auth.orgName")} error={errors.name?.message}>{(a) => <Input {...a} {...register("name")} />}</Field>
          <div className="grid gap-4 sm:grid-cols-3">
            <Field label={t("org.timezone")}>{(a) => <Select {...a} {...register("timezone")}>{zones.map((z) => <option key={z}>{z}</option>)}</Select>}</Field>
            <Field label={t("org.locale")}>{(a) => <Select {...a} {...register("default_locale")}><option value="fr">Français</option><option value="en">English</option></Select>}</Field>
            <Field label={t("org.currency")}>{(a) => <Select {...a} {...register("currency")}><option value="XOF">FCFA (XOF)</option><option value="EUR">EUR</option></Select>}</Field>
          </div>
        </fieldset>
        {canEdit && <Button type="submit" loading={isSubmitting}>{t("common.save")}</Button>}
      </form>
    </CardBody></Card>
  );
}

export default function SettingsPage() {
  const { t } = useI18n();
  const { current } = useOrg();
  if (!current) return null;
  return <><PageHeader title={t("org.settingsTitle")} /><OrgForm key={current.id} org={current} /></>;
}
