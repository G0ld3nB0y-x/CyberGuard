import { Activity, Building2, FileText, Globe, LayoutDashboard, Radar, ShieldAlert, UserCircle, Users, type LucideIcon } from "lucide-react";
import type { Role } from "@/lib/types";
import type { TFn } from "@/lib/i18n";

export interface NavItem {
  href: string; label: (t: TFn) => string; icon: LucideIcon;
  minRole?: Role; soon?: boolean; group: "main" | "org";
}

export const NAV: NavItem[] = [
  { href: "/dashboard", label: (t) => t("nav.dashboard"), icon: LayoutDashboard, group: "main" },
  { href: "/assets", label: (t) => t("nav.assets"), icon: Globe, group: "main" },
  { href: "/scans", label: (t) => t("nav.scans"), icon: Radar, group: "main" },
  { href: "/findings", label: (t) => t("nav.findings"), icon: ShieldAlert, group: "main" },
  { href: "/reports", label: (t) => t("nav.reports"), icon: FileText, group: "main" },
  { href: "/members", label: (t) => t("nav.members"), icon: Users, group: "org" },
  { href: "/audit", label: (t) => t("nav.audit"), icon: Activity, minRole: "admin", group: "org" },
  { href: "/settings", label: (t) => t("nav.settings"), icon: Building2, group: "org" },
  { href: "/profile", label: (t) => t("nav.profile"), icon: UserCircle, group: "org" },
];
