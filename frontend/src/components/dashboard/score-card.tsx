"use client";
import { Info } from "lucide-react";
import { useState } from "react";
import { ScoreRing } from "@/components/score-ring";
import { Badge } from "@/components/ui/badge";
import { Card, CardBody, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { useI18n } from "@/lib/i18n";
import { SEVERITIES, type Level, type ScoreOut } from "@/lib/types";

const TONE = { good: "brand", fair: "warn", poor: "high", critical: "critical", unmeasured: "neutral" } as const;

export function ScoreCard({ score }: { score: ScoreOut | null }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const level: Level = score?.level ?? "unmeasured";
  const value = score?.score ?? null;
  return (
    <Card>
      <CardHeader><CardTitle>{t("dash.score")}</CardTitle>{value !== null && <Badge tone={TONE[level]}>{t(`lvl.${level}`)}</Badge>}</CardHeader>
      <CardBody className="flex flex-col items-center gap-3 text-center">
        <ScoreRing score={value} level={level} label={value === null ? t("dash.scoreEmpty") : `${t("dash.score")} ${value}/100 — ${t(`lvl.${level}`)}`} />
        {value === null ? <>
          <p className="text-sm font-medium">{t("dash.scoreEmpty")}</p>
          <p className="text-xs text-muted">{t("dash.scoreHelp")}</p>
        </> : <dl className="w-full space-y-1 text-left text-xs">
          <div className="flex justify-between"><dt className="text-muted">{t("dash.coverage")}</dt><dd>{score!.assets_measured} / {score!.assets_verified}</dd></div>
          {!!score!.accepted_risk_count && <div className="flex justify-between"><dt className="text-muted">{t("dash.accepted")}</dt><dd>{score!.accepted_risk_count}</dd></div>}
          {!!score!.oldest_measure_days && score!.oldest_measure_days > 30 &&
            <div className="flex justify-between text-warn"><dt>{t("dash.oldest")}</dt><dd>{score!.oldest_measure_days} {t("auth.days")}</dd></div>}
        </dl>}
        <button onClick={() => setOpen(true)} className="inline-flex items-center gap-1.5 text-xs text-brand hover:underline">
          <Info className="h-3.5 w-3.5" aria-hidden /> {t("dash.howScore")}
        </button>
      </CardBody>
      <Dialog open={open} onOpenChange={setOpen} title={t("method.title")} description={t("method.intro")}>
        <div className="space-y-3 text-sm">
          <p>{t("method.penalty")}</p><p>{t("method.asset")}</p><p>{t("method.org")}</p>
          <p className="text-muted">{t("method.unmeasured")}</p><p className="text-muted">{t("method.excluded")}</p>
          {score && <>
            <div><h3 className="mb-1.5 text-xs font-medium text-muted">{t("method.weights")}</h3>
              <ul className="flex flex-wrap gap-x-4 gap-y-1">{SEVERITIES.map((s) => <li key={s}>{t(`sev.${s}`)} : <strong>−{score.weights[s]}</strong></li>)}</ul></div>
            {!!score.per_asset.length && <div><h3 className="mb-1.5 text-xs font-medium text-muted">{t("method.perAsset")}</h3>
              <ul className="max-h-36 space-y-1 overflow-y-auto">{score.per_asset.map((a) => (
                <li key={a.asset_id} className="flex justify-between gap-3"><span className="truncate">{a.value}</span><strong className="tabular-nums">{a.score}</strong></li>))}</ul></div>}
            <p className="text-xs text-muted">{t("method.version")} {score.method_version}</p>
          </>}
        </div>
      </Dialog>
    </Card>
  );
}
