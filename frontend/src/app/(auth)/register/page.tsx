"use client";
import { zodResolver } from "@hookform/resolvers/zod";
import { MailCheck } from "lucide-react";
import Link from "next/link";
import { useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";
import { AuthCard, FormError } from "@/components/auth-card";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { makeSchemas } from "@/lib/schemas";

export default function RegisterPage() {
  const { t } = useI18n();
  const schema = useMemo(() => makeSchemas(t).register, [t]);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const { register, handleSubmit, formState: { errors, isSubmitting } } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema), defaultValues: { full_name: "", email: "", password: "", organization_name: "" },
  });

  const onSubmit = handleSubmit(async (v) => {
    setError(null);
    try {
      await api("/auth/register", { method: "POST", auth: false,
        body: { ...v, organization_name: v.organization_name || undefined } });
      setDone(true);
    } catch (e) { setError((e as Error).message); }
  });

  if (done) {
    return (
      <AuthCard title={t("auth.registered")} subtitle={t("auth.registeredSub")}
        footer={<Link href="/login" className="text-brand hover:underline">{t("auth.signIn")}</Link>}>
        <div className="flex items-center gap-3 rounded-md border border-line bg-bg p-3 text-sm text-muted">
          <MailCheck className="h-5 w-5 shrink-0 text-brand" aria-hidden /> {t("auth.devMail")}
        </div>
      </AuthCard>
    );
  }
  return (
    <AuthCard title={t("auth.registerTitle")} subtitle={t("auth.registerSub")}
      footer={<>{t("auth.hasAccount")} <Link href="/login" className="text-brand hover:underline">{t("auth.signIn")}</Link></>}>
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <FormError message={error} />
        <Field label={t("common.name")} error={errors.full_name?.message}>
          {(a) => <Input autoComplete="name" {...a} {...register("full_name")} />}</Field>
        <Field label={t("common.email")} error={errors.email?.message}>
          {(a) => <Input type="email" autoComplete="email" {...a} {...register("email")} />}</Field>
        <Field label={t("common.password")} error={errors.password?.message} hint={t("v.pwLen")}>
          {(a) => <Input type="password" autoComplete="new-password" {...a} {...register("password")} />}</Field>
        <Field label={t("auth.orgName")} error={errors.organization_name?.message} hint={t("auth.orgHint")}>
          {(a) => <Input autoComplete="organization" {...a} {...register("organization_name")} />}</Field>
        <Button type="submit" className="w-full" loading={isSubmitting}>{t("auth.signUp")}</Button>
      </form>
    </AuthCard>
  );
}
