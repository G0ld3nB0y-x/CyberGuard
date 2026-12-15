"use client";
import { Search } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { useI18n } from "@/lib/i18n";
import { NAV } from "./nav";

/** Page search. Searching assets/findings joins it when those modules exist. */
export function SearchBox() {
  const { t } = useI18n();
  const router = useRouter();
  const [q, setQ] = useState("");
  const [focus, setFocus] = useState(false);
  const results = useMemo(
    () => NAV.filter((i) => !i.soon && q.trim() && i.label(t).toLowerCase().includes(q.trim().toLowerCase())),
    [q, t],
  );
  const go = (href: string) => { setQ(""); router.push(href); };
  return (
    <div className="relative w-full max-w-xs">
      <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted" aria-hidden />
      <input value={q} onChange={(e) => setQ(e.target.value)} onFocus={() => setFocus(true)}
        onBlur={() => setTimeout(() => setFocus(false), 150)}
        onKeyDown={(e) => { if (e.key === "Enter" && results[0]) go(results[0].href); if (e.key === "Escape") setQ(""); }}
        placeholder={t("common.search")} aria-label={t("common.search")}
        className="h-9 w-full rounded-md border border-line bg-bg pl-8 pr-3 text-sm placeholder:text-muted/70" />
      {focus && q.trim() && (
        <ul className="absolute z-40 mt-1 w-full rounded-md border border-line bg-surface p-1 shadow-xl">
          {results.length === 0 && <li className="px-2 py-1.5 text-sm text-muted">{t("common.noResults")}</li>}
          {results.map((r) => (
            <li key={r.href}><Link href={r.href} onClick={() => setQ("")}
              className="flex items-center gap-2 rounded-sm px-2 py-1.5 text-sm hover:bg-raised">
              <r.icon className="h-4 w-4 text-muted" aria-hidden /> {r.label(t)}</Link></li>
          ))}
        </ul>
      )}
    </div>
  );
}
