"use client";
import { Menu as MenuIcon } from "lucide-react";
import { Breadcrumbs } from "./breadcrumbs";
import { Notifications } from "./notifications";
import { OrgSwitcher } from "./org-switcher";
import { SearchBox } from "./search";
import { UserMenu } from "./user-menu";

export function Topbar({ onMenu }: { onMenu: () => void }) {
  return (
    <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-line bg-bg/95 px-4 backdrop-blur">
      <button onClick={onMenu} className="rounded-md p-2 text-muted hover:bg-raised lg:hidden" aria-label="Menu">
        <MenuIcon className="h-5 w-5" aria-hidden />
      </button>
      <Breadcrumbs />
      <div className="ml-auto flex min-w-0 flex-1 items-center justify-end gap-2 md:flex-none">
        <div className="hidden flex-1 sm:flex sm:justify-end"><SearchBox /></div>
        <OrgSwitcher />
        <Notifications />
        <UserMenu />
      </div>
    </header>
  );
}
