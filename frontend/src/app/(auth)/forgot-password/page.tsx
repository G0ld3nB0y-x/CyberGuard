"use client";
import { zodResolver } from "@hookform/resolvers/zod";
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

export default function ForgotPasswordPage() {
  const { t } = useI18n();
  const schema = useMemo(() => makeSchemas(t).forgot, [t]);
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState(false);
  const { register, handleSubmit, formState: { errors, isSubmitting } } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema), defaultValues: { email: "" },
  });
  const onSubmit = handleSubmit(async (v) => {
    setError(null);
    try { await api("/auth/forgot-password", { method: "POST", body: v, auth: false }); setSent(true); }
    catch (e) { setError((e as Error).message); }
  });
  return (
    <AuthCard title={t("auth.forgotTitle")} subtitle={t("auth.forgotSub")}
      footer={<Link href="/login" className="text-brand hover:underline">{t("auth.backToLogin")}</Link>}>
      {sent ? <p className="text-sm" role="status">{t("auth.linkSent")}</p> : (
        <form onSubmit={onSubmit} className="space-y-4" noValidate>
          <FormError message={error} />
          <Field label={t("common.email")} error={errors.email?.message}>
            {(a) => <Input type="email" autoComplete="email" {...a} {...register("email")} />}</Field>
          <Button type="submit" className="w-full" loading={isSubmitting}>{t("auth.sendLink")}</Button>
        </form>
      )}
    </AuthCard>
  );
}
