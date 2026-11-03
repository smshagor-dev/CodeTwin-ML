"use client";

import { FormEvent, useState } from "react";

export default function RefundApprovals() {
  const [result, setResult] = useState<string | null>(null);
  async function approve(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const reference = String(new FormData(event.currentTarget).get("reference") ?? "");
    const r = await fetch(`/api/admin/refunds/${encodeURIComponent(reference)}/approve`, { method: "POST" });
    setResult(`HTTP ${r.status}`);
  }
  return (
    <form onSubmit={approve}>
      <h1>Approve a refund</h1>
      <input name="reference" placeholder="order reference" required />
      <button type="submit">Approve refund</button>
      {result ? <p role="status">{result}</p> : null}
    </form>
  );
}
