"use client";
import { zodResolver } from "@hookform/resolvers/zod";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";
import { AuthCard, FormError } from "@/components/auth-card";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { makeSchemas } from "@/lib/schemas";

function ResetForm() {
  const { t } = useI18n();
  const token = useSearchParams().get("token") ?? "";
  const schema = useMemo(() => makeSchemas(t).reset, [t]);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const { register, handleSubmit, formState: { errors, isSubmitting } } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema), defaultValues: { new_password: "", confirm: "" },
  });
  const onSubmit = handleSubmit(async (v) => {
    setError(null);
    try { await api("/auth/reset-password", { method: "POST", auth: false, body: { token, new_password: v.new_password } }); setDone(true); }
    catch (e) { setError((e as Error).message); }
  });
  return (
    <AuthCard title={t("auth.resetTitle")} footer={<Link href="/login" className="text-brand hover:underline">{t("auth.backToLogin")}</Link>}>
      {done ? <p className="text-sm" role="status">{t("auth.resetDone")}</p> : (
        <form onSubmit={onSubmit} className="space-y-4" noValidate>
          <FormError message={error ?? (token ? null : t("auth.verifyFailed"))} />
          <Field label={t("auth.newPassword")} error={errors.new_password?.message} hint={t("v.pwLen")}>
            {(a) => <Input type="password" autoComplete="new-password" {...a} {...register("new_password")} />}</Field>
          <Field label={t("common.password")} error={errors.confirm?.message}>
            {(a) => <Input type="password" autoComplete="new-password" {...a} {...register("confirm")} />}</Field>
          <Button type="submit" className="w-full" loading={isSubmitting} disabled={!token}>{t("auth.resetAction")}</Button>
        </form>
      )}
    </AuthCard>
  );
}

export default function ResetPasswordPage() { return <Suspense><ResetForm /></Suspense>; }
