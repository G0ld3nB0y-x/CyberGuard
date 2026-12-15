"use client";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { Sidebar } from "@/components/shell/sidebar";
import { Topbar } from "@/components/shell/topbar";
import { Spinner } from "@/components/ui/states";
import { useAuth } from "@/lib/auth";
import { useI18n } from "@/lib/i18n";
import { OrgProvider } from "@/lib/org";

export default function AppLayout({ children }: { children: ReactNode }) {
  const { status } = useAuth();
  const { t } = useI18n();
  const router = useRouter();
  const path = usePathname();
  const [drawer, setDrawer] = useState(false);

  useEffect(() => {
    if (status === "anon") router.replace(`/login?next=${encodeURIComponent(path)}`);
  }, [status, router, path]);

  if (status !== "authed") return <div className="grid min-h-screen place-items-center"><Spinner label={t("common.loading")} /></div>;

  return (
    <OrgProvider>
      <div className="min-h-screen lg:grid lg:grid-cols-[240px_1fr]">
        <aside className="sticky top-0 hidden h-screen lg:block"><Sidebar /></aside>
        {drawer && (
          <div className="fixed inset-0 z-40 lg:hidden">
            <div className="absolute inset-0 bg-black/60" onClick={() => setDrawer(false)} aria-hidden />
            <div className="relative h-full w-64"><Sidebar onNavigate={() => setDrawer(false)} /></div>
          </div>
        )}
        <div className="min-w-0">
          <Topbar onMenu={() => setDrawer(true)} />
          <main className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-6">{children}</main>
        </div>
      </div>
    </OrgProvider>
  );
}
