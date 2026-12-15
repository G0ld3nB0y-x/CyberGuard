"use client";
import { Badge } from "@/components/ui/badge";
import { useI18n } from "@/lib/i18n";
import type { EffectiveAuth } from "@/lib/types";

const TONE = { verified: "brand", pending: "warn", expired: "critical", unverified: "neutral" } as const;

export function AuthBadge({ auth }: { auth: EffectiveAuth }) {
  const { t } = useI18n();
  return (
    <Badge tone={TONE[auth.state]}>
      {t(`state.${auth.state}`)}{auth.source === "inherited" ? ` · ${t("state.inherited")}` : ""}
    </Badge>
  );
}
