import { timingSafeEqual } from "node:crypto";
import { relayHealth } from "@/lib/browser-relay";

export const maxDuration = 60;

/*
  Relay health probe for the deployed instance. Answers only with the
  exact RELAY_HEALTH_KEY from the environment (404 otherwise, so the
  public URL reveals nothing), and the probe only launches the shared
  browser and reports its version: no navigation, no identifier, no
  password. Used to prove the Chromium bundle runs on Vercel.
*/
export async function GET(request: Request): Promise<Response> {
  const expected = process.env.RELAY_HEALTH_KEY;
  const got = new URL(request.url).searchParams.get("key") ?? "";
  const keyOk =
    !!expected &&
    got.length === expected.length &&
    timingSafeEqual(Buffer.from(expected), Buffer.from(got));
  if (!keyOk) {
    return new Response("Not Found", { status: 404 });
  }

  const health = await relayHealth();
  return Response.json({
    ok: health.ok,
    version: health.version,
    detail: health.detail,
    relay: process.env.MSCLONE_PASSWORD_RELAY ?? "off",
    host: process.env.VERCEL ? "vercel" : "local",
    region: process.env.VERCEL_REGION ?? null,
  });
}
