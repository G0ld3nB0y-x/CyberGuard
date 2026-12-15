"use client";
import { ChevronRight } from "lucide-react";
import { usePathname } from "next/navigation";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { NAV } from "./nav";

export function Breadcrumbs() {
  const { t } = useI18n();
  const { current } = useOrg();
  const path = usePathname();
  const page = NAV.find((i) => path === i.href || path.startsWith(i.href + "/"));
  return (
    <nav aria-label="Breadcrumb" className="hidden min-w-0 items-center gap-1.5 text-sm md:flex">
      <span className="truncate text-muted">{current?.name ?? "CyberGuard"}</span>
      {page && <>
        <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
        <span className="truncate font-medium" aria-current="page">{page.label(t)}</span>
      </>}
    </nav>
  );
}
