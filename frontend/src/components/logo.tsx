import { ShieldCheck } from "lucide-react";

export function Logo({ size = "md" }: { size?: "md" | "lg" }) {
  return (
    <span className="inline-flex items-center gap-2 font-semibold tracking-tight">
      <ShieldCheck className={size === "lg" ? "h-7 w-7 text-brand" : "h-5 w-5 text-brand"} aria-hidden />
      <span className={size === "lg" ? "text-xl" : "text-base"}>CyberGuard</span>
    </span>
  );
}
