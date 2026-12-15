import type { ReactNode } from "react";
import { Logo } from "@/components/logo";

export default function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <main className="relative isolate grid min-h-screen place-items-center overflow-hidden px-4 py-10">
      {/* Decorative background: hidden from assistive tech, dimmed so the form always stays readable. */}
      <div aria-hidden className="absolute inset-0 -z-20 bg-cover bg-center bg-no-repeat" style={{ backgroundImage: "url(/auth-bg.webp)" }} />
      <div aria-hidden className="absolute inset-0 -z-10 bg-bg/70" />
      <div className="w-full max-w-sm">
        <div className="mb-8 flex justify-center"><Logo size="lg" /></div>
        {children}
      </div>
    </main>
  );
}
