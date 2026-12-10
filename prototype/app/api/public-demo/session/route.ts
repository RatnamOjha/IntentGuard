import { cookies } from "next/headers";
import { NextRequest, NextResponse } from "next/server";
import {
  customerTokenForSession,
  DEMO_AGENT_ID,
  DEMO_SESSION_COOKIE,
  newDemoSessionId,
  originAllowed,
  rateLimited,
  renderApiUrl,
} from "@/lib/public-demo-auth";

export const runtime = "nodejs";

const CONSENT_RETRY_DELAYS_MS = [1_000, 3_000, 7_000] as const;
const TRANSIENT_UPSTREAM_STATUSES = new Set([502, 503, 504]);

async function recordRefundConsent(token: string): Promise<Response> {
  for (let attempt = 0; ; attempt += 1) {
    let response: Response;
    try {
      response = await fetch(renderApiUrl("/v1/public-demo/refund-consent"), {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        cache: "no-store",
      });
    } catch (cause) {
      const delay = CONSENT_RETRY_DELAYS_MS[attempt];
      if (delay === undefined) throw cause;
      await new Promise<void>((resolve) => setTimeout(resolve, delay));
      continue;
    }

    const delay = CONSENT_RETRY_DELAYS_MS[attempt];
    if (!TRANSIENT_UPSTREAM_STATUSES.has(response.status) || delay === undefined) {
      return response;
    }

    await response.body?.cancel().catch(() => undefined);
    await new Promise<void>((resolve) => setTimeout(resolve, delay));
  }
}

function ipAddress(request: NextRequest) {
  return request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";
}

export async function GET() {
  const current = (await cookies()).get(DEMO_SESSION_COOKIE)?.value;
  return NextResponse.json({ authorized: Boolean(current) });
}

export async function POST(request: NextRequest) {
  if (!originAllowed(
    request.headers.get("origin"),
    request.headers.get("x-forwarded-host") ?? request.headers.get("host") ?? "",
    request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim() ?? request.nextUrl.protocol,
  )) {
    return NextResponse.json({ detail: "Request origin was not allowed." }, { status: 403 });
  }
  if (rateLimited(`session:${ipAddress(request)}`, 30, 60 * 60 * 1000)) {
    return NextResponse.json({ detail: "Please try again later." }, { status: 429 });
  }
  const body = await request.json().catch(() => null) as
    | { allow_refund_agent?: boolean }
    | null;
  if (body?.allow_refund_agent !== true) {
    return NextResponse.json({ detail: "Please accept the demo refund-agent limit first." }, { status: 400 });
  }

  const store = await cookies();
  const previous = store.get(DEMO_SESSION_COOKIE)?.value;
  const sessionId = previous && /^[a-f0-9]{64}$/.test(previous)
    ? previous
    : newDemoSessionId();
  let token: string;
  try {
    token = await customerTokenForSession(sessionId);
  } catch (cause) {
    console.error("public_demo_token_issue_failed", {
      error_type: cause instanceof Error ? cause.name : "unknown",
    });
    return NextResponse.json({ detail: "The demo session could not be created." }, { status: 503 });
  }
  let upstream: Response;
  try {
    upstream = await recordRefundConsent(token);
  } catch (cause) {
    console.error("public_demo_consent_request_failed", {
      error_type: cause instanceof Error ? cause.name : "unknown",
    });
    return NextResponse.json({ detail: "The demo service is starting. Please retry shortly." }, { status: 503 });
  }
  if (!upstream.ok) {
    console.error("public_demo_consent_upstream_failed", {
      status: upstream.status,
    });
    if (TRANSIENT_UPSTREAM_STATUSES.has(upstream.status)) {
      return NextResponse.json(
        { detail: "The demo service is still starting. Please try again in a moment." },
        { status: 503 },
      );
    }
    return NextResponse.json({ detail: "The demo could not record your bounded consent." }, { status: upstream.status });
  }

  const result = NextResponse.json({
    ready: true,
    agent_id: DEMO_AGENT_ID,
    consent: await upstream.json(),
  });
  result.cookies.set(DEMO_SESSION_COOKIE, sessionId, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: 8 * 60 * 60,
  });
  return result;
}
