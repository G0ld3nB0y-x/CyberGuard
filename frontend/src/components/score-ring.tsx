import type { Level } from "@/lib/types";

const COLOR: Record<Level, string> = { good: "#10b981", fair: "#f59e0b", poor: "#f97316", critical: "#ef4444", unmeasured: "#232c3f" };

/** Security score gauge. With no measurement the ring is dashed and empty: no invented value. */
export function ScoreRing({ score, level = "good", label }: { score: number | null; level?: Level; label?: string }) {
  const r = 52, c = 2 * Math.PI * r;
  return (
    <div className="relative h-36 w-36" role="img" aria-label={label ?? (score === null ? "Score non mesuré" : `Score ${score} sur 100`)}>
      <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
        <circle cx="60" cy="60" r={r} fill="none" stroke="#232c3f" strokeWidth="8" strokeDasharray={score === null ? "3 7" : undefined} strokeLinecap="round" />
        {score !== null && <circle cx="60" cy="60" r={r} fill="none" stroke={COLOR[level]} strokeWidth="8" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c * (1 - score / 100)} />}
      </svg>
      <div className="absolute inset-0 grid place-items-center">
        <span className="text-3xl font-semibold tabular-nums">{score ?? "—"}</span>
      </div>
    </div>
  );
}
