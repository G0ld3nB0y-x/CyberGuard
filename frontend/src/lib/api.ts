import type { TokenOut } from "./types";

export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8001";
const BASE = `${API_URL}/api/v1`;

// Access token lives in memory only (never localStorage): an XSS cannot read it from storage.
// The long-lived refresh token is an httpOnly cookie managed by the server.
let accessToken: string | null = null;
let onSessionExpired: (() => void) | null = null;
export const setAccessToken = (t: string | null) => { accessToken = t; };
export const setSessionExpiredHandler = (fn: (() => void) | null) => { onSessionExpired = fn; };

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

function extractMessage(body: unknown, status: number): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail.map((d) => (d as { msg?: string }).msg ?? "").filter(Boolean).join(" ") || "Données invalides";
  }
  return status >= 500 ? "Erreur du serveur. Réessayez dans un instant." : "Requête refusée";
}

let refreshing: Promise<TokenOut | null> | null = null;

/** Single-flight refresh so parallel 401s trigger only one rotation. */
export function refreshSession(): Promise<TokenOut | null> {
  // Concurrent callers share ONE in-flight refresh (a token can only be rotated once); the slot is freed
  // as soon as it settles, so a later expiry triggers a fresh refresh instead of reusing a stale result.
  refreshing ??= (async () => {
    try {
      const res = await fetch(`${BASE}/auth/refresh`, { method: "POST", credentials: "include" });
      if (!res.ok) { setAccessToken(null); return null; }
      const data = (await res.json()) as TokenOut;
      setAccessToken(data.access_token);
      return data;
    } catch { return null; }
  })().finally(() => { refreshing = null; });
  return refreshing;
}

export async function api<T = void>(
  path: string, opts: { method?: string; body?: unknown; auth?: boolean } = {}, retried = false,
): Promise<T> {
  const { method = "GET", body, auth = true } = opts;
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (auth && accessToken) headers.Authorization = `Bearer ${accessToken}`;

  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      method, headers, credentials: "include", body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "Impossible de joindre le serveur. Vérifiez votre connexion.");
  }

  if (res.status === 401 && auth && !retried && !path.startsWith("/auth/")) {
    const renewed = await refreshSession();
    if (renewed) return api<T>(path, opts, true);
    onSessionExpired?.();
  }
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new ApiError(res.status, extractMessage(data, res.status));
  return data as T;
}

/** Authenticated file download (the access token is in memory, so a plain link cannot carry it). */
export async function apiDownload(path: string, retried = false): Promise<{ blob: Blob; filename: string }> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, { credentials: "include", headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {} });
  } catch {
    throw new ApiError(0, "Impossible de joindre le serveur. Vérifiez votre connexion.");
  }
  if (res.status === 401 && !retried) {
    if (await refreshSession()) return apiDownload(path, true);
    onSessionExpired?.();
  }
  if (!res.ok) throw new ApiError(res.status, extractMessage(await res.json().catch(() => null), res.status));
  const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? "rapport.pdf";
  return { blob: await res.blob(), filename: name };
}

export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.rel = "noopener";
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
