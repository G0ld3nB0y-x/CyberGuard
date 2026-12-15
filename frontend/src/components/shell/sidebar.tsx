"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Badge } from "@/components/ui/badge";
import { Logo } from "@/components/logo";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { atLeast } from "@/lib/types";
import { cn } from "@/lib/utils";
import { NAV } from "./nav";

export function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const { t } = useI18n();
  const path = usePathname();
  const { current } = useOrg();
  const items = NAV.filter((i) => !i.minRole || atLeast(current?.role ?? undefined, i.minRole));

  const render = (group: "main" | "org") => (
    <ul className="space-y-0.5">
      {items.filter((i) => i.group === group).map((i) => {
        const active = path === i.href || path.startsWith(i.href + "/");
        const Icon = i.icon;
        const cls = cn("flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm transition-colors",
          active ? "bg-brand-soft text-brand" : "text-muted hover:bg-raised hover:text-fg",
          i.soon && "cursor-not-allowed opacity-60 hover:bg-transparent hover:text-muted");
        return (
          <li key={i.href}>
            {i.soon ? (
              <span className={cls} aria-disabled="true">
                <Icon className="h-4 w-4" aria-hidden /> {i.label(t)}
                <Badge className="ml-auto">{t("nav.soon")}</Badge>
              </span>
            ) : (
              <Link href={i.href} className={cls} aria-current={active ? "page" : undefined} onClick={onNavigate}>
                <Icon className="h-4 w-4" aria-hidden /> {i.label(t)}
              </Link>
            )}
          </li>
        );
      })}
    </ul>
  );

  return (
    <nav aria-label="Principal" className="flex h-full flex-col gap-6 border-r border-line bg-surface px-3 py-4">
      <div className="px-2.5"><Logo /></div>
      <div className="flex-1 space-y-6 overflow-y-auto">
        {render("main")}
        <div className="border-t border-line pt-4">{render("org")}</div>
      </div>
    </nav>
  );
}
