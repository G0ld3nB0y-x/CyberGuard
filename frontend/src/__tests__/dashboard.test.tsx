import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import DashboardPage from "@/app/(app)/dashboard/page";

vi.mock("recharts", () => {
  const Box = ({ children }: { children?: React.ReactNode }) => <div>{children}</div>;
  const Nil = () => null;
  return { ResponsiveContainer: Box, LineChart: Box, BarChart: Box, Line: Nil, Bar: Nil, XAxis: Nil, YAxis: Nil, CartesianGrid: Nil, Tooltip: Nil, Legend: Nil };
});

let OVERVIEW: Record<string, unknown> | null = null;
let orgState: Record<string, unknown>;
vi.mock("@/lib/org", () => ({ useOrg: () => orgState }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { email_verified: true } }) }));
let SEC: Record<string, unknown> = { open_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, open_total: 0, resolved_total: 0, active_scans: 0, scans_total: 0, last_scan_at: null, last_scan_status: null };
const SUMMARY = { total: 5, by_type: { domain: 2, subdomain: 1, ip: 1, web_app: 1 }, verified: 3, pending: 1, expired: 0, unverified: 1, groups: [] };
vi.mock("@/lib/use-api", () => ({ useApi: (path: string | null) => ({
  data: path?.includes("security/overview") ? OVERVIEW : path?.includes("security/summary") ? SEC : path?.includes("assets/summary") ? SUMMARY : path?.includes("members") ? [{ user_id: "1" }, { user_id: "2" }] : [],
  error: null, loading: false, reload: vi.fn() }) }));
vi.mock("@/components/shell/create-org-dialog", () => ({ CreateOrgDialog: () => null }));

const org = { id: "o1", name: "Acme", role: "admin", timezone: "Africa/Dakar" };

describe("dashboard", () => {
  beforeEach(() => { OVERVIEW = null; SEC = { open_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, open_total: 0, resolved_total: 0, active_scans: 0, scans_total: 0, last_scan_at: null, last_scan_status: null }; orgState = { current: org, orgs: [org], loading: false, error: null, reload: vi.fn() }; });

  it("never invents security figures when nothing was scanned", () => {
    render(<DashboardPage />);
    expect(screen.getByText("Non mesuré")).toBeInTheDocument();
    expect(screen.getByText("Aucune analyse réalisée")).toBeInTheDocument();
    expect(screen.getAllByText("—").length).toBeGreaterThanOrEqual(5); // score + 4 severities: unknown, never "0"
  });

  it("shows real open-vulnerability counts once a scan exists", () => {
    SEC = { open_by_severity: { critical: 1, high: 2, medium: 0, low: 3, info: 0 }, open_total: 6, resolved_total: 1, active_scans: 1, scans_total: 2, last_scan_at: "2026-11-20T10:00:00Z", last_scan_status: "completed" };
    render(<DashboardPage />);
    expect(screen.getByText("Critique").nextSibling).toHaveTextContent("1");
    expect(screen.getByText("Élevée").nextSibling).toHaveTextContent("2");
    expect(screen.getByText("Faible").nextSibling).toHaveTextContent("3");
    expect(screen.getByText("6 vulnérabilités ouvertes")).toBeInTheDocument();
    expect(screen.getByText("Analyses actives").nextSibling).toHaveTextContent("1");
  });

  it("distinguishes 'no vulnerability' from 'never scanned'", () => {
    SEC = { ...SEC, scans_total: 3, open_total: 0 };
    render(<DashboardPage />);
    expect(screen.getByText("Aucune vulnérabilité ouverte")).toBeInTheDocument();
    expect(screen.queryByText("Aucune analyse réalisée")).not.toBeInTheDocument();
  });

  it("shows real asset counts from the API", () => {
    render(<DashboardPage />);
    expect(screen.getByText("Domaines").nextSibling).toHaveTextContent("2");
    expect(screen.getByText("Actifs vérifiés").nextSibling).toHaveTextContent("3");
    expect(screen.getByText("À vérifier").nextSibling).toHaveTextContent("2"); // 5 total - 3 verified
  });

  it("marks the first-domain step done once an asset is verified", () => {
    render(<DashboardPage />);
    expect(screen.getByText("Ajouter et vérifier un premier domaine")).toHaveClass("line-through");
  });

  it("derives the onboarding checklist from real data (team has 2 members)", () => {
    render(<DashboardPage />);
    expect(screen.getByText("Inviter un collègue")).toHaveClass("line-through");
  });

  it("invites the user to create an organization when they have none", () => {
    orgState = { current: null, orgs: [], loading: false, error: null, reload: vi.fn() };
    render(<DashboardPage />);
    expect(screen.getByText("Créez votre première organisation")).toBeInTheDocument();
  });

  it("shows an error state with retry", () => {
    orgState = { current: null, orgs: [], loading: false, error: "boom", reload: vi.fn() };
    render(<DashboardPage />);
    expect(screen.getByRole("alert")).toHaveTextContent("boom");
  });

  const overview = ({ score: scoreOver = {}, ...over }: Record<string, unknown> = {}) => ({
    score: { score: 64, level: "fair", assets_measured: 2, assets_verified: 3, oldest_measure_days: 4, accepted_risk_count: 0,
      open_by_severity: { critical: 1, high: 2, medium: 3, low: 2, info: 0 }, method_version: "v1",
      weights: { critical: 30, high: 15, medium: 6, low: 2, info: 0 }, confidence_factor: { confirmed: 1, likely: 0.5 },
      per_asset: [{ asset_id: "a1", value: "banque.sn", type: "domain", score: 45, last_measured_at: null, open_by_severity: {} },
                  { asset_id: "a2", value: "41.82.10.5", type: "ip", score: 88, last_measured_at: null, open_by_severity: {} }], ...(scoreOver as object) },
    history: [{ at: "2026-11-01T10:00:00Z", score: 48, open_total: 14 }, { at: "2026-12-01T10:00:00Z", score: 64, open_total: 8 }],
    weekly: [{ week_start: "2026-11-30", new: 4, resolved: 5 }],
    actions: [{ check_id: "port.exposed.2375", title: "Port 2375 (API Docker) exposé", severity: "critical", count: 1, assets: ["41.82.10.5"], remediation: "Restreignez l'accès par pare-feu.", score_gain: 12 }],
    ...over,
  });

  it("shows the real score with its coverage, and never as 100 for unmeasured assets", () => {
    OVERVIEW = overview();
    render(<DashboardPage />);
    expect(screen.getByRole("img", { name: /Score de sécurité 64\/100 — Moyen/ })).toBeInTheDocument();
    expect(screen.getByText("Actifs mesurés").nextSibling).toHaveTextContent("2 / 3");       // 2 measured out of 3 verified, always visible
    expect(screen.queryByText("Non mesuré")).not.toBeInTheDocument();
  });

  it("warns about stale measurements and discloses accepted risks", () => {
    OVERVIEW = overview({ score: { oldest_measure_days: 45, accepted_risk_count: 2 } });
    render(<DashboardPage />);
    expect(screen.getByText("Mesure la plus ancienne").nextSibling).toHaveTextContent("45 jours");
    expect(screen.getByText("Risques acceptés (non comptés)").nextSibling).toHaveTextContent("2");
  });

  it("explains the method transparently", async () => {
    OVERVIEW = overview();
    render(<DashboardPage />);
    await userEvent.click(screen.getByRole("button", { name: /Comment est calculé le score/ }));
    const d = screen.getByRole("dialog");
    expect(within(d).getByText(/50 % de la moyenne des actifs \+ 50 % de l'actif le plus faible/)).toBeInTheDocument();
    expect(within(d).getByText("−30")).toBeInTheDocument();                                   // critical weight
    expect(within(d).getByText("banque.sn")).toBeInTheDocument();
  });

  it("lists recommended actions with their estimated gain, and charts summarise the trend", () => {
    OVERVIEW = overview();
    render(<DashboardPage />);
    expect(screen.getByText("Port 2375 (API Docker) exposé")).toBeInTheDocument();
    expect(screen.getByText("+12 points")).toBeInTheDocument();
    expect(screen.getByText(/de 48 à 64/)).toBeInTheDocument();
    expect(screen.getByText(/Nouvelles : 4 · Résolues : 5/)).toBeInTheDocument();
  });

  it("shows honest empty states for charts and actions", () => {
    OVERVIEW = overview({ history: [], weekly: [{ week_start: "2026-11-30", new: 0, resolved: 0 }], actions: [] });
    render(<DashboardPage />);
    expect(screen.getByText("L'évolution apparaît après deux analyses.")).toBeInTheDocument();
    expect(screen.getByText("Aucun mouvement sur les 12 dernières semaines.")).toBeInTheDocument();
    expect(screen.getByText("Aucune action prioritaire pour l'instant.")).toBeInTheDocument();
  });
});
