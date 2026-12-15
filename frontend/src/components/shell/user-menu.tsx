"use client";
import { Languages, LogOut, UserCircle } from "lucide-react";
import { useRouter } from "next/navigation";
import { Menu, MenuContent, MenuItem, MenuLabel, MenuSeparator, MenuTrigger } from "@/components/ui/dropdown";
import { useAuth } from "@/lib/auth";
import { useI18n } from "@/lib/i18n";

export function UserMenu() {
  const { user, logout } = useAuth();
  const { t, locale, setLocale } = useI18n();
  const router = useRouter();
  const initials = (user?.full_name ?? "?").split(/\s+/).map((p) => p[0]).slice(0, 2).join("").toUpperCase();
  return (
    <Menu>
      <MenuTrigger className="flex h-9 w-9 items-center justify-center rounded-full border border-line bg-raised text-xs font-semibold hover:border-brand"
        aria-label={user?.full_name}>{initials}</MenuTrigger>
      <MenuContent>
        <MenuLabel>
          <span className="block text-sm font-medium text-fg">{user?.full_name}</span>{user?.email}
        </MenuLabel>
        <MenuSeparator />
        <MenuItem onSelect={() => router.push("/profile")}><UserCircle className="h-4 w-4" aria-hidden /> {t("nav.profile")}</MenuItem>
        <MenuItem onSelect={() => setLocale(locale === "fr" ? "en" : "fr")}>
          <Languages className="h-4 w-4" aria-hidden /> {locale === "fr" ? "English" : "Français"}
        </MenuItem>
        <MenuSeparator />
        <MenuItem onSelect={async () => { await logout(); router.replace("/login"); }}>
          <LogOut className="h-4 w-4" aria-hidden /> {t("auth.signOut")}
        </MenuItem>
      </MenuContent>
    </Menu>
  );
}
