import { NextResponse } from "next/server";
import { publicDemoJwks } from "@/lib/public-demo-auth";

export const runtime = "nodejs";

export async function GET() {
  return NextResponse.json(await publicDemoJwks(), {
    headers: { "Cache-Control": "public, max-age=60, s-maxage=60" },
  });
}
