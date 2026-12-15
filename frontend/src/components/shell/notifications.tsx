"use client";
import { Bell } from "lucide-react";
import { Menu, MenuContent, MenuTrigger } from "@/components/ui/dropdown";
import { useI18n } from "@/lib/i18n";

/** The notification backend ships with the monitoring phase: until then the centre is honestly empty. */
export function Notifications() {
  const { t } = useI18n();
  return (
    <Menu>
      <MenuTrigger className="flex h-9 w-9 items-center justify-center rounded-md text-muted hover:bg-raised hover:text-fg"
        aria-label={t("top.notifications")}><Bell className="h-4 w-4" aria-hidden /></MenuTrigger>
      <MenuContent className="w-72">
        <div className="px-3 py-2 text-sm font-medium">{t("top.notifications")}</div>
        <div className="border-t border-line px-3 py-6 text-center">
          <p className="text-sm">{t("top.noNotifications")}</p>
          <p className="mt-1 text-xs text-muted">{t("top.noNotificationsSub")}</p>
        </div>
      </MenuContent>
    </Menu>
  );
}
