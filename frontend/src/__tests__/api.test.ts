import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, apiDownload, refreshSession, setAccessToken } from "@/lib/api";

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

describe("api client", () => {
  const fetchMock = vi.fn();
  beforeEach(() => { vi.stubGlobal("fetch", fetchMock); fetchMock.mockReset(); setAccessToken("old"); });
  afterEach(() => vi.unstubAllGlobals());

  it("sends the bearer token and cookies", async () => {
    fetchMock.mockResolvedValueOnce(json(200, { ok: 1 }));
    await api("/users/me");
    const [, init] = fetchMock.mock.calls[0];
    expect(init.headers.Authorization).toBe("Bearer old");
    expect(init.credentials).toBe("include");
  });

  it("refreshes once on 401 and replays the request", async () => {
    fetchMock
      .mockResolvedValueOnce(json(401, { detail: "x" }))
      .mockResolvedValueOnce(json(200, { access_token: "new", expires_in: 900, user: {} }))
      .mockResolvedValueOnce(json(200, { hello: "world" }));
    await expect(api("/organizations")).resolves.toEqual({ hello: "world" });
    expect(fetchMock.mock.calls[1][0]).toContain("/auth/refresh");
    expect(fetchMock.mock.calls[2][1].headers.Authorization).toBe("Bearer new");
  });

  it("surfaces the server message as ApiError", async () => {
    fetchMock.mockResolvedValueOnce(json(409, { detail: "Cet utilisateur est déjà membre" }));
    await expect(api("/x", { method: "POST", body: {} })).rejects.toMatchObject({ status: 409, message: "Cet utilisateur est déjà membre" });
  });

  it("turns network failures into a readable error", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await expect(api("/x")).rejects.toBeInstanceOf(ApiError);
  });

  it("downloads a file with the bearer token and reads the server filename", async () => {
    fetchMock.mockResolvedValueOnce(new Response("%PDF-1.4", { status: 200, headers: { "Content-Disposition": 'attachment; filename="cyberguard-rapport-acme-20261212.pdf"' } }));
    const { blob, filename } = await apiDownload("/organizations/o1/reports/r1/download");
    expect(filename).toBe("cyberguard-rapport-acme-20261212.pdf");
    expect(await blob.text()).toBe("%PDF-1.4");
    expect(fetchMock.mock.calls[0][1].headers.Authorization).toBe("Bearer old");
  });

  it("refreshes the session once when a download gets a 401, and reports server errors readably", async () => {
    fetchMock
      .mockResolvedValueOnce(json(401, { detail: "x" }))
      .mockResolvedValueOnce(json(200, { access_token: "fresh", expires_in: 900, user: {} }))
      .mockResolvedValueOnce(json(404, { detail: "Rapport introuvable" }));
    await expect(apiDownload("/x")).rejects.toMatchObject({ status: 404, message: "Rapport introuvable" });
    expect(fetchMock.mock.calls[2][1].headers.Authorization).toBe("Bearer fresh");
  });

  it("shares one in-flight refresh between concurrent callers, but not with later ones", async () => {
    fetchMock.mockResolvedValue(json(200, { access_token: "t", expires_in: 900, user: {} }));
    await Promise.all([refreshSession(), refreshSession(), refreshSession()]);
    expect(fetchMock).toHaveBeenCalledTimes(1);      // strict-mode double effects must not rotate the token twice
    await refreshSession();
    expect(fetchMock).toHaveBeenCalledTimes(2);      // a later expiry refreshes again
  });
});
