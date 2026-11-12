"use client";

import Link from "next/link";
import { useApi } from "@/lib/useApi";

type Me = { user: { name: string; role: string; tenant_id: string } };

export function Nav() {
  const me = useApi<Me>("/api/me");
  const user = me.data?.user;
  return (
    <nav>
      <Link href="/">Home</Link> · <Link href="/orders">Orders</Link> · <Link href="/workspaces">Workspaces</Link>
      {/* Back-office links are only rendered for administrators. */}
      {user?.role === "admin" ? (
        <>
          {" · "}
          <Link href="/admin">Back office</Link>
        </>
      ) : null}
      <span className="who">{user ? `${user.name} (${user.tenant_id})` : <Link href="/login">Sign in</Link>}</span>
    </nav>
  );
}
