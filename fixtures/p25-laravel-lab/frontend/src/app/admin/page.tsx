"use client";

import Link from "next/link";
import { useApi } from "@/lib/useApi";

type Revenue = { tenant_id: string; settled_cents: number };

export default function Admin() {
  const revenue = useApi<Revenue>("/api/admin/reports/revenue");
  return (
    <section>
      <h1>Back office</h1>
      {revenue.error ? <p role="alert">{revenue.error}</p> : <p>Settled revenue: {revenue.data?.settled_cents ?? "…"}</p>}
      <ul>
        <li><Link href="/admin/users">Users</Link></li>
        <li><Link href="/admin/refunds">Refund approvals</Link></li>
      </ul>
    </section>
  );
}
