"use client";

import { use, useState } from "react";
import { useApi } from "@/lib/useApi";

type Order = { order: { reference: string; status: string; amount_cents: number; note: string | null } };

export default function OrderPage({ params }: { params: Promise<{ reference: string }> }) {
  const { reference } = use(params);
  const order = useApi<Order>(`/api/orders/${encodeURIComponent(reference)}`);
  const [result, setResult] = useState<string | null>(null);
  async function act(action: "pay" | "cashback" | "refunds") {
    const r = await fetch(`/api/orders/${encodeURIComponent(reference)}/${action}`, { method: "POST" });
    setResult(`${action}: HTTP ${r.status}`);
  }
  if (order.error) return <p role="alert">{order.error}</p>;
  return (
    <section>
      <h1>Order {reference}</h1>
      <p>Status: {order.data?.order.status ?? "…"}</p>
      <form onSubmit={(e) => { e.preventDefault(); void act("pay"); }}><button type="submit">Pay with sandbox card</button></form>
      <form onSubmit={(e) => { e.preventDefault(); void act("cashback"); }}><button type="submit">Claim cashback</button></form>
      <form onSubmit={(e) => { e.preventDefault(); void act("refunds"); }}><button type="submit">Request refund</button></form>
      {result ? <p role="status">{result}</p> : null}
    </section>
  );
}
