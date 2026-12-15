"use client";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, refreshSession, setAccessToken, setSessionExpiredHandler } from "./api";
import type { TokenOut, User } from "./types";

type Status = "loading" | "authed" | "anon";
interface AuthCtx {
  user: User | null; status: Status;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  setUser: (u: User) => void;
}
const AuthContext = createContext<AuthCtx | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [status, setStatus] = useState<Status>("loading");

  useEffect(() => {
    let alive = true;
    refreshSession().then((d) => {
      if (!alive) return;
      setUser(d?.user ?? null);
      setStatus(d ? "authed" : "anon");
    });
    setSessionExpiredHandler(() => { setUser(null); setStatus("anon"); });
    return () => { alive = false; setSessionExpiredHandler(null); };
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const d = await api<TokenOut>("/auth/login", { method: "POST", body: { email, password }, auth: false });
    setAccessToken(d.access_token);
    setUser(d.user);
    setStatus("authed");
  }, []);

  const logout = useCallback(async () => {
    try { await api("/auth/logout", { method: "POST", auth: false }); } finally {
      setAccessToken(null); setUser(null); setStatus("anon");
      localStorage.removeItem("cg_org");
    }
  }, []);

  const value = useMemo(() => ({ user, status, login, logout, setUser }), [user, status, login, logout]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthCtx {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
