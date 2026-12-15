"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api";

/** GET helper. Passing null skips the request. Stale responses (after an org switch) are ignored. */
export function useApi<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(path !== null);
  const seq = useRef(0);

  const load = useCallback(async () => {
    if (path === null) { setData(null); setLoading(false); return; }
    const id = ++seq.current;
    setLoading(true); setError(null);
    try {
      const d = await api<T>(path);
      if (id === seq.current) setData(d);
    } catch (e) { if (id === seq.current) setError((e as Error).message); }
    finally { if (id === seq.current) setLoading(false); }
  }, [path]);

  useEffect(() => { setData(null); void load(); }, [load]);
  return { data, error, loading, reload: load };
}
