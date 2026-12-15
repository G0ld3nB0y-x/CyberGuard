"use client";
import { Building2, Check, ChevronsUpDown, Plus } from "lucide-react";
import { useState } from "react";
import { Menu, MenuContent, MenuItem, MenuLabel, MenuSeparator, MenuTrigger } from "@/components/ui/dropdown";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { CreateOrgDialog } from "./create-org-dialog";

export function OrgSwitcher() {
  const { t } = useI18n();
  const { orgs, current, select } = useOrg();
  const [open, setOpen] = useState(false);
  return (
    <>
      <Menu>
        <MenuTrigger className="flex h-9 max-w-[14rem] items-center gap-2 rounded-md border border-line bg-bg px-3 text-sm hover:bg-raised"
          aria-label={t("org.switch")}>
          <Building2 className="h-4 w-4 shrink-0 text-muted" aria-hidden />
          <span className="truncate">{current?.name ?? t("org.none")}</span>
          <ChevronsUpDown className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
        </MenuTrigger>
        <MenuContent>
          <MenuLabel>{t("org.switch")}</MenuLabel>
          {orgs.map((o) => (
            <MenuItem key={o.id} onSelect={() => select(o.id)}>
              <span className="flex-1 truncate">{o.name}</span>
              {o.id === current?.id && <Check className="h-4 w-4 text-brand" aria-hidden />}
            </MenuItem>
          ))}
          <MenuSeparator />
          <MenuItem onSelect={() => setOpen(true)}><Plus className="h-4 w-4" aria-hidden /> {t("org.create")}</MenuItem>
        </MenuContent>
      </Menu>
      <CreateOrgDialog open={open} onOpenChange={setOpen} />
    </>
  );
}
