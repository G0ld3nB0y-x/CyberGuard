"use client";
import Link from "next/link";
import { Badge } from "@/components/ui/badge";
import { Card, CardBody, CardHeader, CardTitle } from "@/components/ui/card";
import { useI18n } from "@/lib/i18n";
import type { PortScan, ScanTarget, TlsResult } from "@/lib/types";
import { formatDate } from "@/lib/utils";

const DNS_ROWS = [["A", "a"], ["AAAA", "aaaa"], ["NS", "ns"], ["MX", "mx"], ["TXT", "txt"], ["CAA", "caa"]] as const;
const TONE = { completed: "brand", partial: "warn", failed: "critical", pending: "neutral" } as const;

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return <div><h3 className="mb-2 text-xs font-medium text-muted">{title}</h3>{children}</div>;
}

function Tls({ r, tz, locale }: { r: TlsResult; tz: string; locale: string }) {
  const { t } = useI18n();
  if (!r.reachable) return <p className="text-sm text-muted">{r.ip}:{r.port} — {t("scan.unreachable")}</p>;
  const v = r.verification.ok;
  return (
    <div className="rounded-md border border-line p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <code className="font-mono text-xs">{r.ip}:{r.port}</code>
        <Badge tone={v === true ? "brand" : v === false ? "warn" : "neutral"}>{v === true ? t("scan.verifTrusted") : v === false ? t("scan.verifFailed") : t("scan.verifUnknown")}</Badge>
        {r.negotiated && <span className="text-xs text-muted">{t("scan.negotiated")} : {r.negotiated.version}</span>}
      </div>
      {r.cert && <dl className="mt-2 grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2">
        <div><dt className="inline text-muted">{t("scan.issuer")} : </dt><dd className="inline">{r.cert.issuer_org ?? r.cert.issuer_cn ?? "—"}</dd></div>
        <div><dt className="inline text-muted">{t("scan.expires")} : </dt><dd className="inline">{formatDate(r.cert.not_after, locale, tz)}
          {" "}({r.cert.days_left < 0 ? t("scan.expired") : `${r.cert.days_left} ${t("scan.daysLeft")}`})</dd></div>
        <div><dt className="inline text-muted">{t("scan.cert")} : </dt><dd className="inline">{r.cert.key_type} {r.cert.key_bits} · {r.cert.signature_hash}</dd></div>
      </dl>}
      {r.protocols && <p className="mt-2 text-xs"><span className="text-muted">{t("scan.protocols")} : </span>
        {Object.entries(r.protocols).map(([p, ok]) => <span key={p} className="mr-3">{p} {ok === true ? t("scan.accepted") : ok === false ? t("scan.refused") : t("scan.unknown")}</span>)}</p>}
    </div>
  );
}

export function TargetCard({ target, tz, locale }: { target: ScanTarget; tz: string; locale: string }) {
  const { t } = useI18n();
  const res = target.results ?? {};
  const ports = Array.isArray(res.ports) ? (res.ports as PortScan[]) : null;
  const skipped = !Array.isArray(res.ports) && res.ports?.skipped === "no_verified_ip";
  const d = target.diff;
  const hasChanges = !!d && Object.keys(d).length > 0;
  return (
    <Card>
      <CardHeader>
        <CardTitle><Link href={`/assets/${target.asset_id}`} className="hover:text-brand">{target.asset_value}</Link></CardTitle>
        <Badge tone={TONE[target.status as keyof typeof TONE] ?? "neutral"}>{t(`scan.state.${target.status as "completed"}`)}</Badge>
      </CardHeader>
      <CardBody className="space-y-5">
        {target.error && <p className="text-sm text-muted" role="status">{target.error}</p>}
        {!!target.ran?.length && <p className="text-xs text-muted">{t("scan.checks")} : {target.ran.map((r) => t(`cat.${r as "dns"}`)).join(" · ")}</p>}

        {res.dns && <Section title={t("scan.dns")}>
          <dl className="grid gap-1.5 text-sm">
            {DNS_ROWS.map(([label, key]) => (
              <div key={key} className="grid grid-cols-[4rem_1fr] gap-2"><dt className="text-muted">{label}</dt>
                <dd className="min-w-0 break-all font-mono text-xs">{res.dns![key].length ? res.dns![key].join(" · ") : <span className="font-sans text-muted">{t("scan.noRecord")}</span>}</dd></div>))}
            <div className="grid grid-cols-[4rem_1fr] gap-2"><dt className="text-muted">SPF</dt><dd className="break-all font-mono text-xs">{res.dns.spf.join(" ") || <span className="font-sans text-muted">{t("scan.noRecord")}</span>}</dd></div>
            <div className="grid grid-cols-[4rem_1fr] gap-2"><dt className="text-muted">DMARC</dt><dd className="break-all font-mono text-xs">{res.dns.dmarc.join(" ") || <span className="font-sans text-muted">{t("scan.noRecord")}</span>}</dd></div>
            {!!res.dns.dkim.length && <div className="grid grid-cols-[4rem_1fr] gap-2"><dt className="text-muted">DKIM</dt><dd className="font-mono text-xs">{res.dns.dkim.join(", ")}</dd></div>}
          </dl></Section>}

        {!!res.tls?.length && <Section title={t("scan.tls")}><div className="space-y-2">{res.tls.map((r) => <Tls key={`${r.ip}:${r.port}`} r={r} tz={tz} locale={locale} />)}</div></Section>}

        {ports && <Section title={t("scan.ports")}>
          {ports.map((p) => (
            <div key={p.ip} className="mb-2"><code className="font-mono text-xs text-muted">{p.ip} · {p.scanned}</code>
              {!p.open.length ? <p className="text-sm text-muted">{t("scan.noPorts")}</p>
                : <table className="mt-1 w-full text-sm"><tbody className="divide-y divide-line">{p.open.map((o) => (
                    <tr key={`${o.proto}${o.port}`}><td className="py-1.5 pr-4 font-mono text-xs">{o.port}/{o.proto}</td><td className="py-1.5 pr-4">{o.service ?? "—"}</td>
                      <td className="py-1.5 text-muted">{[o.product, o.version].filter(Boolean).join(" ")}</td></tr>))}</tbody></table>}
            </div>))}</Section>}
        {skipped && <p className="text-sm text-muted">{t("scan.portsSkipped")}</p>}

        <Section title={t("scan.changes")}>
          {!hasChanges ? <p className="text-sm text-muted">{target.diff === null ? t("scan.firstScan") : t("scan.noChanges")}</p> : (
            <ul className="space-y-1 text-sm">
              {d!.ports?.opened.map((o) => <li key={`o${o.ip}${o.port}`}>{t("scan.opened")} : <code className="font-mono text-xs">{o.ip}:{o.port}</code></li>)}
              {d!.ports?.closed.map((o) => <li key={`c${o.ip}${o.port}`}>{t("scan.closed")} : <code className="font-mono text-xs">{o.ip}:{o.port}</code></li>)}
              {Object.entries(d!.dns ?? {}).map(([k, v]) => <li key={k}><span className="font-mono text-xs uppercase">{k}</span> : {v.added.map((x) => `+ ${x}`).concat(v.removed.map((x) => `− ${x}`)).join(" · ")}</li>)}
              {d!.tls?.certificate_changed.map((ip) => <li key={ip}>{t("scan.certChanged")} <code className="font-mono text-xs">{ip}</code></li>)}
            </ul>)}
        </Section>

        <Link href={`/findings?asset_id=${target.asset_id}`} className="inline-block text-sm text-brand hover:underline">{t("scan.viewFindings")}</Link>
      </CardBody>
    </Card>
  );
}
