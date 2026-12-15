"use client";
import { Badge } from "@/components/ui/badge";
import { useI18n } from "@/lib/i18n";
import type { FindingStatus, ScanStatus, Severity } from "@/lib/types";

const SEV_TONE = { critical: "critical", high: "high", medium: "warn", low: "neutral", info: "info" } as const;
const STATUS_TONE = { open: "warn", in_progress: "info", resolved: "brand", accepted_risk: "neutral", false_positive: "neutral" } as const;
const SCAN_TONE = { queued: "neutral", running: "info", completed: "brand", partial: "warn", failed: "critical", cancelled: "neutral" } as const;

export const SEV_DOT = { critical: "bg-critical", high: "bg-orange-500", medium: "bg-warn", low: "bg-muted", info: "bg-info" } as const;

export function SeverityBadge({ severity }: { severity: Severity }) {
  const { t } = useI18n();
  return <Badge tone={SEV_TONE[severity]}>{t(`sev.${severity}`)}</Badge>;
}
export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  const { t } = useI18n();
  return <Badge tone={STATUS_TONE[status]}>{t(`fstatus.${status}`)}</Badge>;
}
export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const { t } = useI18n();
  return <Badge tone={SCAN_TONE[status]}>{t(`scan.status.${status}`)}</Badge>;
}
