import { cookies } from "next/headers";
import { NextRequest, NextResponse } from "next/server";
import {
  customerIdForSession,
  customerTokenForSession,
  DEMO_SESSION_COOKIE,
  originAllowed,
  rateLimited,
  renderApiUrl,
} from "@/lib/public-demo-auth";

export const runtime = "nodejs";

function permitted(path: string, method: string) {
  if (method === "GET" && ["/v1/catalogue", "/v1/shop/cart", "/v1/shop/orders"].includes(path)) return true;
  if (method === "POST" && [
    "/v1/shop/chat", "/v1/shop/cart/items", "/v1/shop/approval", "/v1/shop/checkout",
    "/v1/agent/message", "/v1/evidence",
  ].includes(path)) return true;
  if (method === "DELETE" && /^\/v1\/shop\/cart\/items\/[A-Za-z0-9_-]{1,80}\/[A-Za-z0-9_-]{1,20}$/.test(path)) return true;
  if (method === "GET" && /^\/v1\/evidence\/[A-Za-z0-9_-]{8,100}$/.test(path)) return true;
  return false;
}

export async function handler(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
) {
  const { path: segments } = await context.params;
  const path = `/${segments.join("/")}`;
  const method = request.method.toUpperCase();
  if (!permitted(path, method)) {
    return NextResponse.json({ detail: "This demo operation is not available." }, { status: 404 });
  }
  if (method !== "GET" && !originAllowed(
    request.headers.get("origin"),
    request.headers.get("x-forwarded-host") ?? request.headers.get("host") ?? "",
    request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim() ?? request.nextUrl.protocol,
  )) {
    return NextResponse.json({ detail: "Request origin was not allowed." }, { status: 403 });
  }
  const sessionId = (await cookies()).get(DEMO_SESSION_COOKIE)?.value;
  if (!sessionId || !/^[a-f0-9]{64}$/.test(sessionId)) {
    return NextResponse.json({ detail: "Start a new demo session first." }, { status: 401 });
  }
  if (rateLimited(`session-requests:${sessionId}`, 180, 60_000)) {
    return NextResponse.json({ detail: "Please slow down and try again." }, { status: 429 });
  }

  const token = await customerTokenForSession(sessionId);
  const headers = new Headers({ Authorization: `Bearer ${token}` });
  let body: string | undefined;
  if (method !== "GET") {
    const raw = await request.text();
    if (raw.length > 7_500_000) {
      return NextResponse.json({ detail: "The upload is too large." }, { status: 413 });
    }
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        if (path === "/v1/agent/message") {
          if (parsed.agent_id !== "agt_refund_01") {
            return NextResponse.json({ detail: "Only the demo refund helper is available." }, { status: 403 });
          }
          parsed.customer_id = customerIdForSession(sessionId);
        }
        body = JSON.stringify(parsed);
        headers.set("Content-Type", "application/json");
      } catch {
        return NextResponse.json({ detail: "The request body must be valid JSON." }, { status: 400 });
      }
    }
  }

  let upstream: Response;
  try {
    upstream = await fetch(renderApiUrl(path), {
      method,
      headers,
      body,
      cache: "no-store",
    });
  } catch {
    return NextResponse.json({ detail: "The demo service is unavailable. Please retry." }, { status: 503 });
  }
  const responseHeaders = new Headers();
  const contentType = upstream.headers.get("content-type");
  if (contentType) responseHeaders.set("content-type", contentType);
  responseHeaders.set("Cache-Control", "no-store");
  return new NextResponse(upstream.body, { status: upstream.status, headers: responseHeaders });
}

export const GET = handler;
export const POST = handler;
export const DELETE = handler;
