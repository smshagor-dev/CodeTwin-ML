"use client";

import Link from "next/link";
import { useApi } from "@/lib/useApi";

type Orders = { orders: { reference: string; sku: string; status: string; amount_cents: number }[] };

export default function OrdersPage() {
  const orders = useApi<Orders>("/api/orders");
  if (orders.error) return <p role="alert">{orders.error}</p>;
  return (
    <section>
      <h1>Orders</h1>
      <ul>
        {(orders.data?.orders ?? []).map((o) => (
          <li key={o.reference}>
            <Link href={`/orders/${encodeURIComponent(o.reference)}`}>{o.reference}</Link> — {o.sku} — {o.status}
          </li>
        ))}
      </ul>
    </section>
  );
}
