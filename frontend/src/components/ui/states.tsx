import { AlertTriangle, Loader2, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { Button } from "./button";

export const Spinner = ({ label }: { label?: string }) => (
  <div className="flex items-center justify-center gap-2 p-10 text-sm text-muted" role="status">
    <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> {label}
  </div>
);

export const Skeleton = ({ className }: { className?: string }) =>
  <div className={cn("animate-pulse rounded-md bg-raised", className)} aria-hidden />;

export function EmptyState({ icon: Icon, title, body, action }: {
  icon: LucideIcon; title: string; body?: string; action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center px-6 py-12 text-center">
      <div className="mb-3 rounded-full border border-line bg-raised p-3"><Icon className="h-5 w-5 text-muted" aria-hidden /></div>
      <p className="text-sm font-medium">{title}</p>
      {body && <p className="mt-1 max-w-sm text-sm text-muted">{body}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorState({ title, message, onRetry, retryLabel }: {
  title: string; message?: string; onRetry?: () => void; retryLabel?: string;
}) {
  return (
    <div className="flex flex-col items-center px-6 py-10 text-center" role="alert">
      <AlertTriangle className="mb-3 h-6 w-6 text-critical" aria-hidden />
      <p className="text-sm font-medium">{title}</p>
      {message && <p className="mt-1 max-w-sm text-sm text-muted">{message}</p>}
      {onRetry && <Button variant="secondary" size="sm" className="mt-4" onClick={onRetry}>{retryLabel}</Button>}
    </div>
  );
}
