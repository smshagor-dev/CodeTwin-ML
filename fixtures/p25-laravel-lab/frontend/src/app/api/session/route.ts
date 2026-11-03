import { NextRequest, NextResponse } from "next/server";
import { backendFetch, SESSION_COOKIE } from "@/lib/backend";

export async function POST(request: NextRequest): Promise<NextResponse> {
  const upstream = await backendFetch(request, "login", {
    method: "POST",
    body: await request.text(),
    headers: { "content-type": "application/json" },
  });
  const payload = await upstream.json();
  if (!upstream.ok) return NextResponse.json({ error: payload.error ?? "login failed" }, { status: upstream.status });
  const response = NextResponse.json({ user: payload.user });
  response.cookies.set(SESSION_COOKIE, payload.token, { httpOnly: true, sameSite: "strict", path: "/" });
  return response;
}

export async function DELETE(): Promise<NextResponse> {
  const response = NextResponse.json({ ok: true });
  response.cookies.delete(SESSION_COOKIE);
  return response;
}
