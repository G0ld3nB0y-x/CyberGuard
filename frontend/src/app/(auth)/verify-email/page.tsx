"use client";
import { CheckCircle2, Loader2, XCircle } from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";
import { AuthCard } from "@/components/auth-card";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

function Verify() {
  const { t } = useI18n();
  const token = useSearchParams().get("token");
  const [state, setState] = useState<"loading" | "ok" | "error">("loading");
  const [msg, setMsg] = useState("");
  const started = useRef(false); // tokens are single-use: never submit twice (React strict mode)

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    if (!token) { setState("error"); return; }
    api("/auth/verify-email", { method: "POST", body: { token }, auth: false })
      .then(() => setState("ok"))
      .catch((e: Error) => { setMsg(e.message); setState("error"); });
  }, [token]);

  return (
    <AuthCard title={state === "ok" ? t("auth.verified") : state === "error" ? t("auth.verifyFailed") : t("auth.verifying")}
      footer={<Link href="/login" className="text-brand hover:underline">{t("auth.signIn")}</Link>}>
      <div className="flex items-center gap-3 text-sm" role="status">
        {state === "loading" && <Loader2 className="h-5 w-5 animate-spin text-muted" aria-hidden />}
        {state === "ok" && <CheckCircle2 className="h-5 w-5 text-brand" aria-hidden />}
        {state === "error" && <><XCircle className="h-5 w-5 text-critical" aria-hidden /> <span className="text-muted">{msg}</span></>}
      </div>
    </AuthCard>
  );
}

export default function VerifyEmailPage() { return <Suspense><Verify /></Suspense>; }
