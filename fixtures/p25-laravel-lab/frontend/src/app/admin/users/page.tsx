"use client";

import { useApi } from "@/lib/useApi";

type Users = { users: { id: number; name: string; role: string }[] };

export default function AdminUsers() {
  // The back office still uses the legacy directory endpoint.
  const users = useApi<Users>("/api/legacy/admin/users");
  if (users.error) return <p role="alert">{users.error}</p>;
  return (
    <ul>
      {(users.data?.users ?? []).map((u) => (
        <li key={u.id}>{u.name} — {u.role}</li>
      ))}
    </ul>
  );
}
