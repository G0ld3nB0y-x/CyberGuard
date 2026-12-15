"use client";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api } from "./api";
import type { Org } from "./types";

interface OrgCtx {
  orgs: Org[]; current: Org | null; loading: boolean; error: string | null;
  select: (id: string) => void; reload: () => Promise<void>;
}
const OrgContext = createContext<OrgCtx | null>(null);

export function OrgProvider({ children }: { children: ReactNode }) {
  const [orgs, setOrgs] = useState<Org[]>([]);
  const [currentId, setCurrentId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    try {
      setError(null);
      setOrgs(await api<Org[]>("/organizations"));
    } catch (e) { setError((e as Error).message); } finally { setLoading(false); }
  }, []);

  useEffect(() => { setCurrentId(localStorage.getItem("cg_org")); void reload(); }, [reload]);

  // The stored id is only a UI preference: the server re-checks membership on every request.
  const current = useMemo(() => orgs.find((o) => o.id === currentId) ?? orgs[0] ?? null, [orgs, currentId]);
  const select = useCallback((id: string) => { setCurrentId(id); localStorage.setItem("cg_org", id); }, []);

  const value = useMemo(() => ({ orgs, current, loading, error, select, reload }), [orgs, current, loading, error, select, reload]);
  return <OrgContext.Provider value={value}>{children}</OrgContext.Provider>;
}

export function useOrg(): OrgCtx {
  const ctx = useContext(OrgContext);
  if (!ctx) throw new Error("useOrg must be used inside OrgProvider");
  return ctx;
}
