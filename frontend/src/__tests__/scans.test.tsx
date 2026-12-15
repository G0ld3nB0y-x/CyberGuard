import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import FindingDetailPage from "@/app/(app)/findings/[id]/page";
import FindingsPage from "@/app/(app)/findings/page";
import ScansPage from "@/app/(app)/scans/page";
import { LaunchScanDialog } from "@/components/scans/launch-dialog";
import { TargetCard } from "@/components/scans/target-card";
import type { Asset, Finding, Scan, ScanTarget } from "@/lib/types";

const push = vi.fn();
const apiMock = vi.fn();
const reload = vi.fn();
let role = "analyst";
let data: Record<string, unknown> = {};
const seen: string[] = [];

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push, replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(""),
  useParams: () => ({ id: "f1" }),
}));
vi.mock("@/lib/api", () => ({ api: (...a: unknown[]) => apiMock(...a) }));
vi.mock("@/lib/org", () => ({ useOrg: () => ({ current: { id: "o1", name: "Acme", role, timezone: "Africa/Dakar" } }) }));
vi.mock("@/lib/use-api", () => ({ useApi: (path: string | null) => {
  if (path) seen.push(path);
  const key = Object.keys(data).find((k) => path?.includes(k));
  return { data: key ? data[key] : null, error: null, loading: false, reload };
} }));

const asset = (id: string, value: string, max: string): Asset => ({
  id, type: "domain", value, label: null, group_name: null, notes: null, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z",
  authorization: { state: "verified", source: "direct", method: "manual", expires_at: "2027-01-01T00:00:00Z", scope: { max_profile: max as never, include_subdomains: false }, parent: null },
});
const scan = (over: Partial<Scan> = {}): Scan => ({
  id: "s1", profile: "standard", status: "completed", trigger: "manual", created_at: "2026-11-20T10:00:00Z", started_at: null, finished_at: null,
  error: null, summary: { critical: 0, high: 1, medium: 2, low: 0, info: 0 }, target_count: 1, asset_values: ["exemple.sn"], targets: null, ...over,
});
const finding = (over: Partial<Finding> = {}): Finding => ({
  id: "f1", ref: "CG-AB12CD34", asset_id: "a1", asset_value: "exemple.sn", asset_type: "domain", scan_id: "s1", check_id: "port.exposed.3389", category: "ports",
  title: "Port 3389 (RDP) accessible depuis Internet", severity: "high", confidence: "confirmed", status: "open", status_note: null,
  description: "Le port répond.", impact: "Très ciblé.", remediation: "Restreindre.", evidence: { port: 3389 }, references: ["https://wiki.mozilla.org/x"],
  occurrences: 2, first_detected_at: "2026-11-01T00:00:00Z", last_seen_at: "2026-11-20T00:00:00Z", last_verified_at: "2026-11-20T00:00:00Z", resolved_at: null, ...over,
});

beforeEach(() => { push.mockReset(); apiMock.mockReset(); reload.mockReset(); seen.length = 0; role = "analyst"; data = {}; });

describe("launch scan dialog", () => {
  it("caps the profile at the weakest selected authorization and sends that profile", async () => {
    data = { "assets?state=verified": { items: [asset("a1", "exemple.sn", "advanced"), asset("a2", "limite.sn", "light")], total: 2, limit: 100, offset: 0 } };
    apiMock.mockResolvedValueOnce(scan({ id: "new1" }));
    render(<LaunchScanDialog orgId="o1" open onOpenChange={vi.fn()} preselect={null} />);
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByLabelText(/exemple\.sn/));
    expect(within(dialog).getByRole("option", { name: "Avancée" })).not.toBeDisabled();
    await userEvent.click(within(dialog).getByLabelText(/limite\.sn/));
    expect(within(dialog).getByRole("option", { name: "Avancée" })).toBeDisabled();       // light-only asset caps everything
    expect(within(dialog).getByRole("option", { name: "Standard" })).toBeDisabled();
    expect(within(dialog).getByText("Profil limité par l'autorisation d'un actif sélectionné")).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Lancer l'analyse" }));
    await waitFor(() => expect(push).toHaveBeenCalledWith("/scans/new1"));
    expect(apiMock.mock.calls[0][1].body).toMatchObject({ profile: "light" });
    expect(apiMock.mock.calls[0][1].body.asset_ids).toHaveLength(2);
  });

  it("cannot start without a selection and explains when nothing is verified", () => {
    data = { "assets?state=verified": { items: [], total: 0, limit: 100, offset: 0 } };
    render(<LaunchScanDialog orgId="o1" open onOpenChange={vi.fn()} />);
    expect(screen.getByText("Aucun actif vérifié")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Lancer l'analyse" })).toBeDisabled();
  });

  it("shows the server refusal", async () => {
    data = { "assets?state=verified": { items: [asset("a1", "exemple.sn", "advanced")], total: 1, limit: 100, offset: 0 } };
    apiMock.mockRejectedValueOnce(new Error("Analyse refusée — exemple.sn : analysé il y a moins de 5 minutes"));
    render(<LaunchScanDialog orgId="o1" open onOpenChange={vi.fn()} />);
    await userEvent.click(screen.getByLabelText(/exemple\.sn/));
    await userEvent.click(screen.getByRole("button", { name: "Lancer l'analyse" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("moins de 5 minutes");
  });
});

describe("scans list", () => {
  afterEach(() => vi.useRealTimers());

  it("shows status and severity counts, and hides the launch button from viewers", () => {
    data = { "/scans?": { items: [scan()], total: 1, limit: 20, offset: 0 } };
    role = "viewer";
    render(<ScansPage />);
    expect(screen.getByText("Terminée")).toBeInTheDocument();
    expect(screen.getByText(/1 Élevée/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Lancer une analyse/ })).not.toBeInTheDocument();
  });

  it("refreshes automatically while a scan is running", () => {
    vi.useFakeTimers();
    data = { "/scans?": { items: [scan({ status: "running", summary: {} })], total: 1, limit: 20, offset: 0 } };
    render(<ScansPage />);
    expect(reload).not.toHaveBeenCalled();
    act(() => { vi.advanceTimersByTime(8100); });
    expect(reload).toHaveBeenCalledTimes(2);
  });
});

describe("scan target card", () => {
  const target = (over: Partial<ScanTarget> = {}): ScanTarget => ({
    id: "t1", asset_id: "a1", asset_value: "exemple.sn", asset_type: "domain", status: "completed", error: null, notes: null, ran: ["dns", "tls", "ports"], finished_at: null,
    diff: { ports: { opened: [{ ip: "8.8.8.8", port: 3389 }], closed: [] }, dns: { a: { added: ["8.8.4.4"], removed: ["8.8.8.8"] } } },
    results: {
      dns: { a: ["8.8.8.8"], aaaa: [], ns: ["ns1.exemple.sn"], mx: [], txt: [], caa: [], spf: ["v=spf1 -all"], dmarc: [], dkim: ["google"], dnssec: false, failed: [] },
      tls: [{ ip: "8.8.8.8", port: 443, reachable: true, verification: { ok: false, error: "self-signed certificate" }, negotiated: { version: "TLSv1.3", cipher: "X", bits: 256 },
        cert: { issuer_cn: "Let's", issuer_org: "Acme CA", not_after: "2026-12-01T00:00:00Z", days_left: -3, key_type: "RSA", key_bits: 2048, signature_hash: "sha256", self_signed: true },
        protocols: { TLSv1: false, "TLSv1.1": null, "TLSv1.2": true, "TLSv1.3": true } }],
      ports: [{ ip: "8.8.8.8", scanned: "top-100", version_detection: false, open: [{ port: 3389, proto: "tcp", service: "ms-wbt-server", product: null, version: null }] }],
    }, ...over,
  });

  it("renders DNS, TLS (with expiry and unknown probes), ports and changes", () => {
    render(<TargetCard target={target()} tz="Africa/Dakar" locale="fr" />);
    expect(screen.getByText("v=spf1 -all")).toBeInTheDocument();
    expect(screen.getByText("Certificat non reconnu")).toBeInTheDocument();
    expect(screen.getByText(/expiré/)).toBeInTheDocument();
    expect(screen.getByText(/TLSv1.1 indéterminé/)).toBeInTheDocument();      // unknown is shown as unknown, never as "safe"
    expect(screen.getByText("3389/tcp")).toBeInTheDocument();
    expect(screen.getByText(/Ports nouvellement ouverts/)).toBeInTheDocument();
    expect(screen.getByText(/\+ 8\.8\.4\.4/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Voir les vulnérabilités/ })).toHaveAttribute("href", "/findings?asset_id=a1");
  });

  it("explains how to enable port scanning instead of showing an empty table, and handles a first scan", () => {
    render(<TargetCard target={target({ diff: null, results: { dns: undefined, ports: { skipped: "no_verified_ip" } } })} tz="Africa/Dakar" locale="fr" />);
    expect(screen.getByText(/ajoutez et vérifiez l'adresse IP du serveur/)).toBeInTheDocument();
    expect(screen.getByText(/Première analyse de cet actif/)).toBeInTheDocument();
  });

  it("shows failure reasons", () => {
    render(<TargetCard target={target({ status: "failed", error: "le nom de domaine ne se résout pas", results: {}, ran: [] })} tz="Africa/Dakar" locale="fr" />);
    expect(screen.getByText("le nom de domaine ne se résout pas")).toBeInTheDocument();
  });
});

describe("findings", () => {
  it("lists only active findings by default and can be scoped to an asset", () => {
    data = { "/findings?": { items: [finding()], total: 1, limit: 25, offset: 0 } };
    render(<FindingsPage />);
    expect(seen.some((p) => p.includes("status=active"))).toBe(true);
    expect(screen.getByRole("link", { name: /Port 3389/ })).toHaveAttribute("href", "/findings/f1");
    expect(screen.getByText("CG-AB12CD34")).toBeInTheDocument();
  });

  it("requires a justification to accept a risk or flag a false positive", async () => {
    data = { "/findings/f1": finding() };
    render(<FindingDetailPage />);
    await userEvent.selectOptions(screen.getByLabelText("Statut"), "accepted_risk");
    expect(screen.getByRole("button", { name: "Enregistrer les modifications" })).toBeDisabled();
    expect(screen.getByText("Une justification est obligatoire pour ce statut.")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Justification"), "VPN en place, validé DSI");
    expect(screen.getByRole("button", { name: "Enregistrer les modifications" })).not.toBeDisabled();
    apiMock.mockResolvedValueOnce({});
    await userEvent.click(screen.getByRole("button", { name: "Enregistrer les modifications" }));
    await waitFor(() => expect(apiMock).toHaveBeenCalledWith("/organizations/o1/findings/f1", { method: "PATCH", body: { status: "accepted_risk", status_note: "VPN en place, validé DSI" } }));
  });

  it("is read-only for viewers and flags 'likely' findings as not proven", () => {
    role = "viewer";
    data = { "/findings/f1": finding({ confidence: "likely", status_note: "Note existante" }) };
    render(<FindingDetailPage />);
    expect(screen.queryByLabelText("Statut")).not.toBeInTheDocument();
    expect(screen.getByText("Note existante")).toBeInTheDocument();
    expect(screen.getAllByText("Probable : indice fort, mais non prouvé de façon certaine.").length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: /wiki.mozilla.org/ })).toHaveAttribute("rel", "noopener noreferrer");
  });
});
