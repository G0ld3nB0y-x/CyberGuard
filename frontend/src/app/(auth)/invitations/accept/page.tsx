"use client";
import { CheckCircle2, Loader2, XCircle } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";
import { AuthCard } from "@/components/auth-card";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useI18n } from "@/lib/i18n";
import type { Org } from "@/lib/types";

function Accept() {
  const { t } = useI18n();
  const { status } = useAuth();
  const router = useRouter();
  const token = useSearchParams().get("token");
  const [state, setState] = useState<"loading" | "ok" | "error">("loading");
  const [msg, setMsg] = useState("");
  const started = useRef(false);

  useEffect(() => {
    if (status === "loading") return;
    if (status === "anon") { router.replace(`/login?next=${encodeURIComponent(`/invitations/accept?token=${token ?? ""}`)}`); return; }
    if (started.current) return;
    started.current = true;
    if (!token) { setState("error"); return; }
    api<Org>("/invitations/accept", { method: "POST", body: { token } })
      .then((org) => { localStorage.setItem("cg_org", org.id); setState("ok"); setTimeout(() => router.replace("/dashboard"), 1200); })
      .catch((e: Error) => { setMsg(e.message); setState("error"); });
  }, [status, token, router]);

  return (
    <AuthCard title={state === "ok" ? t("auth.accepted") : t("auth.acceptTitle")}
      footer={<Link href="/dashboard" className="text-brand hover:underline">{t("nav.dashboard")}</Link>}>
      <div className="flex items-center gap-3 text-sm" role="status">
        {state === "loading" && <><Loader2 className="h-5 w-5 animate-spin text-muted" aria-hidden /> {t("auth.accepting")}</>}
        {state === "ok" && <CheckCircle2 className="h-5 w-5 text-brand" aria-hidden />}
        {state === "error" && <><XCircle className="h-5 w-5 text-critical" aria-hidden /> <span className="text-muted">{msg}</span></>}
      </div>
    </AuthCard>
  );
}

export default function AcceptPage() { return <Suspense><Accept /></Suspense>; }
