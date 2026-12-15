"use client";
import * as M from "@radix-ui/react-dropdown-menu";
import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

export const Menu = M.Root;
export const MenuTrigger = M.Trigger;
export const MenuLabel = ({ className, ...p }: ComponentProps<typeof M.Label>) =>
  <M.Label className={cn("px-2 py-1.5 text-xs text-muted", className)} {...p} />;
export const MenuSeparator = () => <M.Separator className="my-1 h-px bg-line" />;

export function MenuContent({ className, ...p }: ComponentProps<typeof M.Content>) {
  return (
    <M.Portal>
      <M.Content align="end" sideOffset={6}
        className={cn("z-50 min-w-56 rounded-md border border-line bg-surface p-1 shadow-xl", className)} {...p} />
    </M.Portal>
  );
}

export const MenuItem = ({ className, ...p }: ComponentProps<typeof M.Item>) =>
  <M.Item className={cn("flex cursor-pointer items-center gap-2 rounded-sm px-2 py-1.5 text-sm outline-none data-[highlighted]:bg-raised", className)} {...p} />;
