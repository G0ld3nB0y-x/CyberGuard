"use client";
import { ListChecks } from "lucide-react";
import { SeverityBadge } from "@/components/findings/badges";
import { Badge } from "@/components/ui/badge";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/states";
import { useI18n } from "@/lib/i18n";
import type { Action } from "@/lib/types";

export function ActionsCard({ actions }: { actions: Action[] }) {
  const { t } = useI18n();
  return (
    <Card>
      <CardHeader><CardTitle>{t("dash.actions")}</CardTitle></CardHeader>
      {!actions.length ? <EmptyState icon={ListChecks} title={t("dash.actionsEmpty")} />
        : <ol className="divide-y divide-line">
            {actions.map((a, i) => (
              <li key={a.check_id} className="px-5 py-3.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs tabular-nums text-muted">{i + 1}.</span><span className="text-sm font-medium">{a.title}</span>
                  <SeverityBadge severity={a.severity} />
                  {a.score_gain > 0 && <Badge tone="brand">+{a.score_gain} {t("dash.gain")}</Badge>}
                </div>
                <p className="mt-1 line-clamp-2 text-sm text-muted">{a.remediation}</p>
                <p className="mt-1 text-xs text-muted">{t("dash.affected")} : {a.assets.join(", ")}</p>
              </li>))}
          </ol>}
    </Card>
  );
}
