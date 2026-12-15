import { forwardRef, useId, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from "react";
import { cn } from "@/lib/utils";

const base =
  "h-9 w-full rounded-md border border-line bg-bg px-3 text-sm text-fg placeholder:text-muted/70 disabled:opacity-60 aria-[invalid=true]:border-critical";

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(
  ({ className, ...p }, ref) => <input ref={ref} className={cn(base, className)} {...p} />,
);
Input.displayName = "Input";

export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(
  ({ className, ...p }, ref) => <select ref={ref} className={cn(base, "pr-8", className)} {...p} />,
);
Select.displayName = "Select";

/** Label + control + hint/error, wired with aria-describedby / aria-invalid. */
export function Field({ label, error, hint, children }: {
  label: string; error?: string; hint?: string;
  children: (a: { id: string; "aria-invalid": boolean; "aria-describedby"?: string }) => ReactNode;
}) {
  const id = useId();
  const note = error ?? hint;
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="text-sm font-medium text-fg">{label}</label>
      {children({ id, "aria-invalid": !!error, "aria-describedby": note ? `${id}-note` : undefined })}
      {note && <p id={`${id}-note`} role={error ? "alert" : undefined}
        className={cn("text-xs", error ? "text-critical" : "text-muted")}>{note}</p>}
    </div>
  );
}
