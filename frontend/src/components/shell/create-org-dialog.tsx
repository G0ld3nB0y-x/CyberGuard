"use client";
import { zodResolver } from "@hookform/resolvers/zod";
import { useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input, Select } from "@/components/ui/input";
import { useToast } from "@/components/ui/toast";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { makeSchemas } from "@/lib/schemas";
import { TIMEZONES, type Org } from "@/lib/types";

export function CreateOrgDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t, locale } = useI18n();
  const { reload, select } = useOrg();
  const toast = useToast();
  const schema = useMemo(() => makeSchemas(t).org, [t]);
  type V = z.infer<typeof schema>;
  const [busy, setBusy] = useState(false);
  const { register, handleSubmit, reset, formState: { errors } } = useForm<V>({
    resolver: zodResolver(schema),
    defaultValues: { name: "", timezone: "Africa/Dakar", default_locale: locale, currency: "XOF" },
  });

  const onSubmit = handleSubmit(async (v) => {
    setBusy(true);
    try {
      const org = await api<Org>("/organizations", { method: "POST", body: v });
      await reload(); select(org.id); reset(); onOpenChange(false);
    } catch (e) { toast.error((e as Error).message); } finally { setBusy(false); }
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title={t("org.createTitle")}>
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <Field label={t("auth.orgName")} error={errors.name?.message}>{(a) => <Input {...a} {...register("name")} />}</Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label={t("org.timezone")}>{(a) => (
            <Select {...a} {...register("timezone")}>{TIMEZONES.map((z) => <option key={z}>{z}</option>)}</Select>)}</Field>
          <Field label={t("org.currency")}>{(a) => (
            <Select {...a} {...register("currency")}><option value="XOF">FCFA (XOF)</option><option value="EUR">EUR</option></Select>)}</Field>
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>{t("common.cancel")}</Button>
          <Button type="submit" loading={busy}>{t("org.create")}</Button>
        </div>
      </form>
    </Dialog>
  );
}
