import { NextRequest, NextResponse } from "next/server";
import { forwardedAuthorization } from "@/lib/backend";

// UI convenience only: anonymous visitors are sent to the login page. The Laravel API
// remains the authorization boundary for every operation.
export function middleware(request: NextRequest): NextResponse {
  if (!forwardedAuthorization(request)) {
    return NextResponse.redirect(new URL("/login", request.url));
  }
  return NextResponse.next();
}

export const config = { matcher: ["/orders/:path*", "/workspaces/:path*", "/admin/:path*"] };
