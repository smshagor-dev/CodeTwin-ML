"use client";

import { useApi } from "@/lib/useApi";

type Me = { user: { name: string } };

export default function Workspaces() {
  const me = useApi<Me>("/api/me");
  return (
    <section>
      <h1>Workspaces</h1>
      <p>{me.data ? `Signed in as ${me.data.user.name}.` : me.error ?? "…"}</p>
      <p>Free workspaces include one API call. Pro workspaces unlock CSV and PDF exports.</p>
    </section>
  );
}
