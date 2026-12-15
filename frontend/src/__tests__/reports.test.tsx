import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import ReportsPage from "@/app/(app)/reports/page";
import type { Report } from "@/lib/types";

const apiMock = vi.fn();
const downloadMock = vi.fn();
const saveMock = vi.fn();
const reload = vi.fn();
let role = "analyst";
let data: Record<string, unknown> = {};

vi.mock("@/lib/api", () => ({
  api: (...a: unknown[]) => apiMock(...a), apiDownload: (...a: unknown[]) => downloadMock(...a), saveBlob: (...a: unknown[]) => saveMock(...a),
}));
vi.mock("@/lib/org", () => ({ useOrg: () => ({ current: { id: "o1", name: "Acme", role, timezone: "Africa/Dakar" } }) }));
vi.mock("@/lib/use-api", () => ({ useApi: (path: string | null) => {
  const key = Object.keys(data).find((k) => path?.includes(k));
  return { data: key ? data[key] : null, error: null, loading: false, reload };
} }));

const report = (over: Partial<Report> = {}): Report => ({
  id: "r1", title: "Rapport T4", language: "fr", status: "ready", score: 64, size_bytes: 48210, sha256: "ab".repeat(32), parameters: {},
  created_at: "2026-12-01T10:00:00Z", created_by: null, error: null, ...over,
});

beforeEach(() => { apiMock.mockReset(); downloadMock.mockReset(); saveMock.mockReset(); reload.mockReset(); role = "analyst";
  data = { "/reports?": { items: [report()], total: 1, limit: 20, offset: 0 }, "/assets?limit=100": { items: [
    { id: "a1", value: "exemple.sn" }, { id: "a2", value: "autre.sn" }], total: 2, limit: 100, offset: 0 } }; });

describe("reports page", () => {
  it("lists reports with score, size and a short fingerprint", () => {
    render(<ReportsPage />);
    expect(screen.getByText("Rapport T4")).toBeInTheDocument();
    expect(screen.getByText("64")).toBeInTheDocument();
    expect(screen.getByText("48 Ko")).toBeInTheDocument();
    expect(screen.getByText(/^abababab/)).toBeInTheDocument();
    expect(screen.getByText(/Ce n'est ni une certification, ni une attestation de conformité/)).toBeInTheDocument();
  });

  it("downloads through the authenticated helper and saves the file", async () => {
    const blob = new Blob(["%PDF"]);
    downloadMock.mockResolvedValueOnce({ blob, filename: "rapport.pdf" });
    render(<ReportsPage />);
    await userEvent.click(screen.getByRole("button", { name: /Télécharger Rapport T4/ }));
    await waitFor(() => expect(saveMock).toHaveBeenCalledWith(blob, "rapport.pdf"));
    expect(downloadMock).toHaveBeenCalledWith("/organizations/o1/reports/r1/download");
  });

  it("generates a report with the chosen options and shows server refusals", async () => {
    apiMock.mockRejectedValueOnce(new Error("Aucune analyse terminée sur ce périmètre : lancez une analyse avant de générer un rapport"));
    render(<ReportsPage />);
    await userEvent.click(screen.getByRole("button", { name: "Générer un rapport" }));
    const d = screen.getByRole("dialog");
    await userEvent.selectOptions(within(d).getByLabelText("Langue du rapport"), "en");
    await userEvent.click(within(d).getByLabelText("Inclure les preuves techniques"));
    await userEvent.click(within(d).getByRole("button", { name: "Générer un rapport" }));
    expect(await within(d).findByRole("alert")).toHaveTextContent("lancez une analyse");
    expect(apiMock).toHaveBeenCalledWith("/organizations/o1/reports", { method: "POST", body: { title: undefined, language: "en", include_evidence: false, asset_ids: undefined } });
  });

  it("requires at least one asset for a partial scope, then sends the selection", async () => {
    apiMock.mockResolvedValueOnce(report());
    render(<ReportsPage />);
    await userEvent.click(screen.getByRole("button", { name: "Générer un rapport" }));
    const d = screen.getByRole("dialog");
    await userEvent.selectOptions(within(d).getByLabelText("Périmètre"), "some");
    await userEvent.click(within(d).getByRole("button", { name: "Générer un rapport" }));
    expect(await within(d).findByText("Sélectionnez au moins un actif.")).toBeInTheDocument();
    expect(apiMock).not.toHaveBeenCalled();
    await userEvent.click(within(d).getByLabelText("autre.sn"));
    await userEvent.click(within(d).getByRole("button", { name: "Générer un rapport" }));
    await waitFor(() => expect(apiMock.mock.calls[0][1].body.asset_ids).toEqual(["a2"]));
  });

  it("only administrators can delete, and deletion needs confirmation", async () => {
    render(<ReportsPage />);
    expect(screen.queryByRole("button", { name: /Supprimer Rapport T4/ })).not.toBeInTheDocument();
  });

  it("deletes after confirmation for admins; viewers cannot generate", async () => {
    role = "admin";
    apiMock.mockResolvedValueOnce(undefined);
    const { unmount } = render(<ReportsPage />);
    await userEvent.click(screen.getByRole("button", { name: /Supprimer Rapport T4/ }));
    expect(apiMock).not.toHaveBeenCalled();
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Supprimer" }));
    await waitFor(() => expect(apiMock).toHaveBeenCalledWith("/organizations/o1/reports/r1", { method: "DELETE" }));
    unmount();
    role = "viewer";
    render(<ReportsPage />);
    expect(screen.queryByRole("button", { name: "Générer un rapport" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Télécharger Rapport T4/ })).toBeInTheDocument();    // read-only role may still download
  });
});
