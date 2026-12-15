"use client";
import { Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useI18n } from "@/lib/i18n";
import type { HistoryPoint, WeekPoint } from "@/lib/types";

const AXIS = { fontSize: 11, fill: "#8b95a7" };
const TIP = { backgroundColor: "#1a2133", border: "1px solid #232c3f", borderRadius: 8, fontSize: 12, color: "#e8ecf3" };
const day = (iso: string, locale: string) => new Intl.DateTimeFormat(locale === "en" ? "en-GB" : "fr-FR", { day: "2-digit", month: "short" }).format(new Date(iso));

export function ScoreHistoryChart({ points }: { points: HistoryPoint[] }) {
  const { t, locale } = useI18n();
  if (points.length < 2) return <p className="py-10 text-center text-sm text-muted">{t("dash.historyEmpty")}</p>;
  const first = points[0].score, last = points[points.length - 1].score;
  const data = points.map((p) => ({ label: day(p.at, locale), score: p.score, open: p.open_total }));
  return (
    <div>
      <div className="h-48" aria-hidden>
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
            <CartesianGrid stroke="#232c3f" vertical={false} />
            <XAxis dataKey="label" tick={AXIS} tickLine={false} axisLine={false} />
            <YAxis domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} tick={AXIS} tickLine={false} axisLine={false} />
            <Tooltip contentStyle={TIP} />
            <Line type="monotone" dataKey="score" stroke="#10b981" strokeWidth={2} dot={{ r: 3, fill: "#10b981" }} name={t("dash.score")} />
          </LineChart>
        </ResponsiveContainer>
      </div>
      <p className="mt-2 text-xs text-muted">{t("dash.history")} : {t("dash.from")} {first} {t("dash.to")} {last} ({points.length})</p>
    </div>
  );
}

export function WeeklyChart({ weeks }: { weeks: WeekPoint[] }) {
  const { t, locale } = useI18n();
  if (!weeks.some((w) => w.new || w.resolved)) return <p className="py-10 text-center text-sm text-muted">{t("dash.weeklyEmpty")}</p>;
  const data = weeks.map((w) => ({ label: day(w.week_start, locale), new: w.new, resolved: w.resolved }));
  const sum = (k: "new" | "resolved") => weeks.reduce((n, w) => n + w[k], 0);
  return (
    <div>
      <div className="h-48" aria-hidden>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 8, right: 8, left: -22, bottom: 0 }}>
            <CartesianGrid stroke="#232c3f" vertical={false} />
            <XAxis dataKey="label" tick={AXIS} tickLine={false} axisLine={false} interval={2} />
            <YAxis allowDecimals={false} tick={AXIS} tickLine={false} axisLine={false} />
            <Tooltip contentStyle={TIP} cursor={{ fill: "#ffffff08" }} />
            <Legend wrapperStyle={{ fontSize: 12 }} />
            <Bar dataKey="new" name={t("dash.new")} fill="#f59e0b" radius={[3, 3, 0, 0]} />
            <Bar dataKey="resolved" name={t("dash.resolved")} fill="#10b981" radius={[3, 3, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <p className="mt-2 text-xs text-muted">{t("dash.new")} : {sum("new")} · {t("dash.resolved")} : {sum("resolved")}</p>
    </div>
  );
}
