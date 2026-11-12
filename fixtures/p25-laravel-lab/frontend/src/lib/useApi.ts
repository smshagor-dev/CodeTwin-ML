"use client";

import { useEffect, useState } from "react";

export type ApiState<T> = { status: number | null; data: T | null; error: string | null };

/** Same-origin GET through the Next.js proxy; failures are shown, never hidden. */
export function useApi<T>(path: string): ApiState<T> {
  const [state, setState] = useState<ApiState<T>>({ status: null, data: null, error: null });
  useEffect(() => {
    let live = true;
    fetch(path, { credentials: "same-origin" })
      .then(async (r) => {
        const body = await r.json().catch(() => null);
        if (live) setState({ status: r.status, data: r.ok ? body : null, error: r.ok ? null : body?.error ?? `HTTP ${r.status}` });
      })
      .catch((e: unknown) => live && setState({ status: null, data: null, error: String(e) }));
    return () => {
      live = false;
    };
  }, [path]);
  return state;
}
