import type { ReactNode } from "react";
import { Card, CardBody } from "@/components/ui/card";

export function AuthCard({ title, subtitle, children, footer }: {
  title: string; subtitle?: string; children: ReactNode; footer?: ReactNode;
}) {
  return (
    <>
      <Card><CardBody className="p-6">
        <h1 className="text-lg font-semibold">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted">{subtitle}</p>}
        <div className="mt-5">{children}</div>
      </CardBody></Card>
      {footer && <p className="mt-5 text-center text-sm text-fg/80">{footer}</p>}
    </>
  );
}

export function FormError({ message }: { message: string | null }) {
  if (!message) return null;
  return <p role="alert" className="rounded-md border border-critical/30 bg-critical/10 px-3 py-2 text-sm text-critical">{message}</p>;
}
