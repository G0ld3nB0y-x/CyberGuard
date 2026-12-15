"use client";
import { zodResolver } from "@hookform/resolvers/zod";
import { UserPlus, Users } from "lucide-react";
import { useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input, Select } from "@/components/ui/input";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import { makeSchemas } from "@/lib/schemas";
import { ROLES, atLeast, canAssign, type Invitation, type Member, type Role } from "@/lib/types";
import { useApi } from "@/lib/use-api";
import { formatDate } from "@/lib/utils";

export default function MembersPage() {
  const { t, locale } = useI18n();
  const { user } = useAuth();
  const { current } = useOrg();
  const toast = useToast();
  const base = current ? `/organizations/${current.id}` : null;
  const isAdmin = atLeast(current?.role ?? undefined, "admin");
  const members = useApi<Member[]>(base ? `${base}/members` : null);
  const invites = useApi<Invitation[]>(base && isAdmin ? `${base}/invitations` : null);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [toRemove, setToRemove] = useState<Member | null>(null);
  const [busy, setBusy] = useState(false);

  const schema = useMemo(() => makeSchemas(t).invite, [t]);
  const assignable = ROLES.filter((r) => canAssign(current?.role ?? undefined, r));
  const form = useForm<z.infer<typeof schema>>({ resolver: zodResolver(schema), defaultValues: { email: "", role: "viewer" } });

  if (!current) return null;
  const role = current.role ?? undefined;

  const invite = form.handleSubmit(async (v) => {
    try {
      await api(`${base}/members`, { method: "POST", body: v });
      toast.success(t("mem.invited")); form.reset(); setInviteOpen(false); invites.reload();
    } catch (e) { toast.error((e as Error).message); }
  });

  const changeRole = async (m: Member, newRole: Role) => {
    try { await api(`${base}/members/${m.user_id}`, { method: "PATCH", body: { role: newRole } }); toast.success(t("mem.roleChanged")); }
    catch (e) { toast.error((e as Error).message); }
    members.reload();
  };

  const remove = async () => {
    if (!toRemove) return;
    setBusy(true);
    try {
      await api(`${base}/members/${toRemove.user_id}`, { method: "DELETE" });
      toast.success(t("mem.removed")); setToRemove(null); members.reload();
    } catch (e) { toast.error((e as Error).message); } finally { setBusy(false); }
  };

  return (
    <>
      <PageHeader title={t("mem.title")} actions={isAdmin && (
        <Button onClick={() => setInviteOpen(true)}><UserPlus className="h-4 w-4" aria-hidden /> {t("mem.invite")}</Button>)} />

      <Card>
        {members.loading ? <div className="space-y-3 p-5"><Skeleton className="h-10" /><Skeleton className="h-10" /></div>
          : members.error ? <ErrorState title={t("err.title")} message={members.error} onRetry={members.reload} retryLabel={t("common.retry")} />
          : !members.data?.length ? <EmptyState icon={Users} title={t("common.noResults")} />
          : <div className="overflow-x-auto"><table className="w-full text-sm">
              <thead><tr className="border-b border-line text-left text-xs text-muted">
                <th className="px-5 py-3 font-medium">{t("common.name")}</th><th className="px-5 py-3 font-medium">{t("common.role")}</th>
                <th className="hidden px-5 py-3 font-medium sm:table-cell">{t("mem.joined")}</th>
                <th className="px-5 py-3 text-right font-medium"><span className="sr-only">{t("common.actions")}</span></th></tr></thead>
              <tbody className="divide-y divide-line">
                {members.data.map((m) => {
                  const self = m.user_id === user?.id;
                  const manageable = isAdmin && !self && canAssign(role, m.role);
                  return (
                    <tr key={m.user_id}>
                      <td className="px-5 py-3"><div className="font-medium">{m.full_name} {self && <span className="font-normal text-muted">({t("common.you")})</span>}</div>
                        <div className="text-xs text-muted">{m.email}</div></td>
                      <td className="px-5 py-3">{manageable
                        ? <Select aria-label={t("common.role")} className="w-44" value={m.role} onChange={(e) => changeRole(m, e.target.value as Role)}>
                            {assignable.map((r) => <option key={r} value={r}>{t(`role.${r}`)}</option>)}</Select>
                        : <Badge tone={m.role === "owner" ? "brand" : "neutral"}>{t(`role.${m.role}`)}</Badge>}</td>
                      <td className="hidden px-5 py-3 text-muted sm:table-cell">{formatDate(m.joined_at, locale, current.timezone)}</td>
                      <td className="px-5 py-3 text-right">{(manageable || self) &&
                        <Button variant="ghost" size="sm" onClick={() => setToRemove(m)}>{self ? t("mem.leave") : t("common.remove")}</Button>}</td>
                    </tr>);
                })}
              </tbody></table></div>}
      </Card>

      {isAdmin && !!invites.data?.length && (
        <Card className="mt-6">
          <CardHeader><CardTitle>{t("mem.pending")}</CardTitle></CardHeader>
          <ul className="divide-y divide-line">
            {invites.data.map((i) => (
              <li key={i.id} className="flex items-center justify-between gap-3 px-5 py-3 text-sm">
                <span>{i.email} <Badge className="ml-2">{t(`role.${i.role}`)}</Badge></span>
                <span className="text-xs text-muted">{t("mem.expires")} {formatDate(i.expires_at, locale, current.timezone)}</span>
              </li>))}
          </ul>
        </Card>)}

      <Dialog open={inviteOpen} onOpenChange={setInviteOpen} title={t("mem.invite")}>
        <form onSubmit={invite} className="space-y-4" noValidate>
          <Field label={t("common.email")} error={form.formState.errors.email?.message}>
            {(a) => <Input type="email" {...a} {...form.register("email")} />}</Field>
          <Field label={t("common.role")}>{(a) => (
            <Select {...a} {...form.register("role")}>{assignable.map((r) => <option key={r} value={r}>{t(`role.${r}`)}</option>)}</Select>)}</Field>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="ghost" onClick={() => setInviteOpen(false)}>{t("common.cancel")}</Button>
            <Button type="submit" loading={form.formState.isSubmitting}>{t("mem.inviteSend")}</Button>
          </div>
        </form>
      </Dialog>

      <Dialog open={!!toRemove} onOpenChange={(o) => !o && setToRemove(null)} title={t("mem.removeTitle")}
        description={toRemove ? `${toRemove.full_name} ${t("mem.removeBody")}` : undefined}>
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="ghost" onClick={() => setToRemove(null)}>{t("common.cancel")}</Button>
          <Button variant="danger" loading={busy} onClick={remove}>{t("common.confirm")}</Button>
        </div>
      </Dialog>
    </>
  );
}
