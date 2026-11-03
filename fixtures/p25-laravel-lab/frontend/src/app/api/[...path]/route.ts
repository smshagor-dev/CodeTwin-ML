import { NextRequest, NextResponse } from "next/server";
import { backendFetch } from "@/lib/backend";

type Context = { params: Promise<{ path: string[] }> };

async function proxy(request: NextRequest, context: Context): Promise<NextResponse> {
  const { path } = await context.params;
  if (path.some((segment) => segment === ".." || segment.includes("/"))) {
    return NextResponse.json({ error: "invalid path" }, { status: 400 });
  }
  const search = request.nextUrl.search;
  const body = ["GET", "HEAD"].includes(request.method) ? undefined : await request.text();
  const upstream = await backendFetch(request, path.map(encodeURIComponent).join("/") + search, {
    method: request.method,
    body,
    headers: body ? { "content-type": request.headers.get("content-type") ?? "application/json" } : undefined,
  });
  return new NextResponse(await upstream.text(), {
    status: upstream.status,
    headers: { "content-type": upstream.headers.get("content-type") ?? "application/json" },
  });
}

export const GET = proxy;
export const POST = proxy;
export const PATCH = proxy;
export const PUT = proxy;
export const DELETE = proxy;
