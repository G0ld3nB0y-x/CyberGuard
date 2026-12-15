"use client";
import { zodResolver } from "@hookform/resolvers/zod";
import { ShieldQuestion } from "lucide-react";
import { useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";
import { FormError } from "@/components/auth-card";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, Input, Select } from "@/components/ui/input";
import { useToast } from "@/components/ui/toast";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useI18n, type Locale } from "@/lib/i18n";
import { makeSchemas } from "@/lib/schemas";
import type { User } from "@/lib/types";

export default function ProfilePage() {
  const { t, locale, setLocale } = useI18n();
  const { user, setUser } = useAuth();
  const toast = useToast();
  const schemas = useMemo(() => makeSchemas(t), [t]);
  const [lang, setLang] = useState<Locale>(user?.locale ?? locale);
  const [pwError, setPwError] = useState<string | null>(null);

  const profile = useForm<z.infer<typeof schemas.profile>>({
    resolver: zodResolver(schemas.profile), defaultValues: { full_name: user?.full_name ?? "" },
  });
  const pw = useForm<z.infer<typeof schemas.changePassword>>({
    resolver: zodResolver(schemas.changePassword), defaultValues: { current_password: "", new_password: "" },
  });

  const saveProfile = profile.handleSubmit(async (v) => {
    try {
      const u = await api<User>("/users/me", { method: "PATCH", body: { ...v, locale: lang } });
      setUser(u); setLocale(lang); toast.success(t("common.saved"));
    } catch (e) { toast.error((e as Error).message); }
  });

  const savePassword = pw.handleSubmit(async (v) => {
    setPwError(null);
    try { await api("/users/me/change-password", { method: "POST", body: v }); pw.reset(); toast.success(t("prof.pwChanged")); }
    catch (e) { setPwError((e as Error).message); }
  });

  return (
    <>
      <PageHeader title={t("prof.title")} />
      <div className="max-w-xl space-y-6">
        <Card><CardBody>
          <form onSubmit={saveProfile} className="space-y-4" noValidate>
            <Field label={t("common.email")}>{(a) => <Input {...a} value={user?.email ?? ""} disabled readOnly />}</Field>
            <Field label={t("common.name")} error={profile.formState.errors.full_name?.message}>
              {(a) => <Input {...a} {...profile.register("full_name")} />}</Field>
            <Field label={t("common.language")}>{(a) => (
              <Select {...a} value={lang} onChange={(e) => setLang(e.target.value as Locale)}>
                <option value="fr">Français</option><option value="en">English</option></Select>)}</Field>
            <Button type="submit" loading={profile.formState.isSubmitting}>{t("common.save")}</Button>
          </form>
        </CardBody></Card>

        <Card>
          <CardHeader><CardTitle>{t("prof.password")}</CardTitle></CardHeader>
          <CardBody>
            <form onSubmit={savePassword} className="space-y-4" noValidate>
              <FormError message={pwError} />
              <Field label={t("prof.current")} error={pw.formState.errors.current_password?.message}>
                {(a) => <Input type="password" autoComplete="current-password" {...a} {...pw.register("current_password")} />}</Field>
              <Field label={t("auth.newPassword")} error={pw.formState.errors.new_password?.message} hint={t("v.pwLen")}>
                {(a) => <Input type="password" autoComplete="new-password" {...a} {...pw.register("new_password")} />}</Field>
              <Button type="submit" variant="secondary" loading={pw.formState.isSubmitting}>{t("prof.password")}</Button>
            </form>
          </CardBody>
        </Card>

        <Card><CardBody className="flex items-center gap-3">
          <ShieldQuestion className="h-5 w-5 text-muted" aria-hidden />
          <div className="flex-1"><p className="text-sm font-medium">{t("prof.mfa")}</p><p className="text-xs text-muted">{t("prof.mfaSoon")}</p></div>
          <Badge>{t("nav.soon")}</Badge>
        </CardBody></Card>
      </div>
    </>
  );
}
