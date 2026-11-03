import type { NextRequest } from "next/server";

const SESSION_COOKIE = "ct_session";

/** The Laravel API this frontend fronts. Only a loopback origin is accepted. */
export function backendOrigin(): string {
  const origin = process.env.LAB_API_ORIGIN ?? "";
  const url = new URL(origin);
  if (url.protocol !== "http:" || !["127.0.0.1", "[::1]"].includes(url.hostname)) {
    throw new Error("LAB_API_ORIGIN must be a loopback http origin");
  }
  return url.origin;
}

/** Forwards the caller's identity: an explicit bearer token, else the session cookie. */
export function forwardedAuthorization(request: NextRequest): string | undefined {
  const header = request.headers.get("authorization");
  if (header) return header;
  const session = request.cookies.get(SESSION_COOKIE)?.value;
  return session ? `Bearer ${session}` : undefined;
}

export async function backendFetch(request: NextRequest, path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("accept", "application/json");
  const authorization = forwardedAuthorization(request);
  if (authorization) headers.set("authorization", authorization);
  return fetch(`${backendOrigin()}/api/${path}`, { ...init, headers, redirect: "manual", cache: "no-store" });
}

export { SESSION_COOKIE };
