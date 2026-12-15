import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import AssetsPage from "@/app/(app)/assets/page";
import { AuthorizationPanel } from "@/components/assets/authorization-panel";
import type { Asset, Authorization } from "@/lib/types";

const push = vi.fn();
const apiMock = vi.fn();
let role = "analyst";
let listData: unknown;
let authList: Authorization[] = [];
const seenPaths: string[] = [];

vi.mock("next/navigation", () => ({ useRouter: () => ({ push, replace: vi.fn() }) }));
vi.mock("@/lib/api", () => ({ api: (...a: unknown[]) => apiMock(...a) }));
vi.mock("@/lib/org", () => ({ useOrg: () => ({ current: { id: "o1", name: "Acme", role, timezone: "Africa/Dakar" } }) }));
vi.mock("@/lib/use-api", () => ({ useApi: (path: string | null) => {
  if (path) seenPaths.push(path);
  const data = path?.endsWith("/authorizations") ? authList : path?.includes("assets/summary")
    ? { total: 1, by_type: {}, verified: 0, pending: 0, expired: 0, unverified: 1, groups: ["Prod"] } : listData;
  return { data, error: null, loading: false, reload: vi.fn() };
} }));

const asset = (over: Partial<Asset> = {}): Asset => ({
  id: "a1", type: "domain", value: "exemple.sn", label: "Site", group_name: "Prod", notes: null,
  created_at: "2026-01-01T10:00:00Z", updated_at: "2026-01-01T10:00:00Z",
  authorization: { state: "unverified", source: null, method: null, expires_at: null, scope: null, parent: null }, ...over,
});

describe("assets list", () => {
  beforeEach(() => { push.mockReset(); apiMock.mockReset(); seenPaths.length = 0; role = "analyst";
    listData = { items: [asset(), asset({ id: "a2", value: "app.exemple.sn", type: "subdomain",
      authorization: { state: "verified", source: "inherited", method: "dns_txt", expires_at: "2027-01-01T00:00:00Z", scope: null, parent: "exemple.sn" } })], total: 2, limit: 25, offset: 0 }; });

  it("lists assets with their verification state, inherited included", () => {
    render(<AssetsPage />);
    expect(screen.getByRole("link", { name: "exemple.sn" })).toHaveAttribute("href", "/assets/a1");
    const table = within(screen.getByRole("table"));
    expect(table.getByText("Non vérifié")).toBeInTheDocument();
    expect(table.getByText(/Vérifié · hérité/)).toBeInTheDocument();
  });

  it("applies filters to the API query", async () => {
    render(<AssetsPage />);
    await userEvent.selectOptions(screen.getByLabelText("Type"), "ip");
    await waitFor(() => expect(seenPaths.some((p) => p.includes("type=ip"))).toBe(true));
  });

  it("validates the add form and shows server-side refusals", async () => {
    render(<AssetsPage />);
    await userEvent.click(screen.getByRole("button", { name: /Ajouter un actif/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Ajouter un actif" }));
    expect(await within(dialog).findByText("Ce champ est obligatoire")).toBeInTheDocument();
    expect(apiMock).not.toHaveBeenCalled();

    apiMock.mockRejectedValueOnce(new Error("Cible refusée : adresse privée ou non routable."));
    await userEvent.selectOptions(within(dialog).getByLabelText("Type"), "ip");
    await userEvent.type(within(dialog).getByLabelText("Valeur"), "10.0.0.1");
    await userEvent.click(within(dialog).getByRole("button", { name: "Ajouter un actif" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("adresse privée");
    expect(push).not.toHaveBeenCalled();
  });

  it("creates the asset and opens it to start verification", async () => {
    apiMock.mockResolvedValueOnce(asset({ id: "new1" }));
    render(<AssetsPage />);
    await userEvent.click(screen.getByRole("button", { name: /Ajouter un actif/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Valeur"), "exemple.sn");
    await userEvent.click(within(dialog).getByRole("button", { name: "Ajouter un actif" }));
    await waitFor(() => expect(push).toHaveBeenCalledWith("/assets/new1"));
    expect(apiMock.mock.calls[0][0]).toBe("/organizations/o1/assets");
    expect(apiMock.mock.calls[0][1].body).toMatchObject({ type: "domain", value: "exemple.sn" });
  });

  it("hides the add button from viewers", () => {
    role = "viewer";
    render(<AssetsPage />);
    expect(screen.queryByRole("button", { name: /Ajouter un actif/ })).not.toBeInTheDocument();
  });
});

describe("authorization panel", () => {
  const pending: Authorization = {
    id: "z1", method: "dns_txt", status: "pending", state: "pending", created_at: "2026-01-01T10:00:00Z",
    verified_at: null, expires_at: null, challenge_expires_at: "2026-01-08T10:00:00Z",
    scope: { max_profile: "standard", include_subdomains: false }, manual_signatory: null, manual_reference: null,
    last_checked_at: null, last_error: "Enregistrement TXT introuvable : _cyberguard-challenge.exemple.sn",
    instructions: { kind: "dns_txt", record_type: "TXT", record_name: "_cyberguard-challenge.exemple.sn", record_value: "cyberguard-verification=abc123" },
  };
  const panel = (a: Asset, r: string) => render(<AuthorizationPanel asset={a} orgId="o1" role={r as never} timezone="Africa/Dakar" onChanged={vi.fn()} />);
  beforeEach(() => { apiMock.mockReset(); authList = []; });

  it("shows the exact DNS record to publish and the last check error", () => {
    authList = [pending];
    panel(asset(), "analyst");
    expect(screen.getByText("_cyberguard-challenge.exemple.sn")).toBeInTheDocument();
    expect(screen.getByText("cyberguard-verification=abc123")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("introuvable");
  });

  it("runs the check when the user asks", async () => {
    authList = [pending];
    apiMock.mockResolvedValueOnce({ ...pending, state: "verified", status: "verified", last_error: null });
    panel(asset(), "analyst");
    await userEvent.click(screen.getByRole("button", { name: "Vérifier maintenant" }));
    await waitFor(() => expect(apiMock).toHaveBeenCalledWith("/organizations/o1/assets/a1/authorizations/z1/check", { method: "POST" }));
  });

  it("offers manual authorization to admins only, never DNS for IP assets", () => {
    const ip = asset({ type: "ip", value: "8.8.8.8" });
    const { unmount } = panel(ip, "analyst");
    expect(screen.queryByText("Enregistrement DNS TXT")).not.toBeInTheDocument();
    expect(screen.queryByText("Autorisation manuelle")).not.toBeInTheDocument();
    unmount();
    panel(ip, "admin");
    expect(screen.getByText("Autorisation manuelle")).toBeInTheDocument();
  });

  it("requires the attestation checkbox before recording a manual authorization", async () => {
    panel(asset({ type: "ip", value: "8.8.8.8" }), "owner");
    await userEvent.click(screen.getByText("Autorisation manuelle"));
    await userEvent.type(screen.getByLabelText("Signataire"), "A. Diop");
    await userEvent.type(screen.getByLabelText(/Référence du document/), "CONTRAT-14");
    await userEvent.click(screen.getByRole("button", { name: "Enregistrer l'autorisation" }));
    expect(await screen.findAllByRole("alert")).not.toHaveLength(0);
    expect(apiMock).not.toHaveBeenCalled();
  });

  it("is read-only for viewers", () => {
    panel(asset(), "viewer");
    expect(screen.getByText("Votre rôle ne permet pas de modifier l'autorisation.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Générer la preuve à publier" })).not.toBeInTheDocument();
  });
});
