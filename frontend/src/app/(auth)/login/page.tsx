"use client";
import { zodResolver } from "@hookform/resolvers/zod";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";
import { AuthCard, FormError } from "@/components/auth-card";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { useAuth } from "@/lib/auth";
import { useI18n } from "@/lib/i18n";
import { makeSchemas } from "@/lib/schemas";
import { safeNext } from "@/lib/utils";

function LoginForm() {
  const { t } = useI18n();
  const { login, status } = useAuth();
  const router = useRouter();
  const params = useSearchParams();
  const schema = useMemo(() => makeSchemas(t).login, [t]);
  const [error, setError] = useState<string | null>(null);
  const { register, handleSubmit, formState: { errors, isSubmitting } } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema), defaultValues: { email: "", password: "" },
  });

  useEffect(() => { if (status === "authed") router.replace(safeNext(params.get("next"))); }, [status, router, params]);

  const onSubmit = handleSubmit(async (v) => {
    setError(null);
    try { await login(v.email, v.password); router.replace(safeNext(params.get("next"))); }
    catch (e) { setError((e as Error).message); }
  });

  return (
    <AuthCard title={t("auth.loginTitle")} subtitle={t("auth.loginSub")}
      footer={<>{t("auth.noAccount")} <Link href="/register" className="text-brand hover:underline">{t("auth.signUp")}</Link></>}>
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <FormError message={error} />
        <Field label={t("common.email")} error={errors.email?.message}>
          {(a) => <Input type="email" autoComplete="email" {...a} {...register("email")} />}</Field>
        <Field label={t("common.password")} error={errors.password?.message}>
          {(a) => <Input type="password" autoComplete="current-password" {...a} {...register("password")} />}</Field>
        <Button type="submit" className="w-full" loading={isSubmitting}>{t("auth.signIn")}</Button>
        <p className="text-center text-sm"><Link href="/forgot-password" className="text-muted hover:text-fg">{t("auth.forgot")}</Link></p>
      </form>
    </AuthCard>
  );
}

export default function LoginPage() { return <Suspense><LoginForm /></Suspense>; }
