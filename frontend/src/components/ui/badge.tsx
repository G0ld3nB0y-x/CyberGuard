import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";

const tones = {
  neutral: "bg-raised text-muted border-line",
  brand: "bg-brand-soft text-brand border-brand/30",
  critical: "bg-critical/10 text-critical border-critical/30",
  warn: "bg-warn/10 text-warn border-warn/30",
  info: "bg-info/10 text-info border-info/30",
  high: "bg-orange-500/10 text-orange-400 border-orange-500/30",
};

export function Badge({ tone = "neutral", className, ...p }: HTMLAttributes<HTMLSpanElement> & { tone?: keyof typeof tones }) {
  return <span className={cn("inline-flex items-center rounded-sm border px-2 py-0.5 text-xs font-medium", tones[tone], className)} {...p} />;
}
