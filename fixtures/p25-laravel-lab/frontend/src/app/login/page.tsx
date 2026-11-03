"use client";

import { FormEvent, useState } from "react";

export default function Login() {
  const [error, setError] = useState<string | null>(null);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const r = await fetch("/api/session", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: form.get("email"), password: form.get("password") }),
    });
    if (r.ok) window.location.assign("/orders");
    else setError((await r.json().catch(() => null))?.error ?? `HTTP ${r.status}`);
  }
  return (
    <form onSubmit={submit}>
      <h1>Sign in</h1>
      <input name="email" type="email" placeholder="email" required />
      <input name="password" type="password" placeholder="password" required />
      <button type="submit">Sign in</button>
      {error ? <p role="alert">{error}</p> : null}
    </form>
  );
}
