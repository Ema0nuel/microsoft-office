import { appendSecurityLog } from "@/lib/security-log";

/*
  Security probe log — CLAUDE.md security testing section.
  Every probe result POSTs here and lands in a local log file for review.
  The actual write lives in lib/security-log.ts so the server-side relay
  and this endpoint share one writer.
*/

export async function POST(request: Request) {
  let payload: unknown;
  try {
    payload = await request.json();
  } catch {
    payload = { raw: await request.text().catch(() => "") };
  }

  await appendSecurityLog({
    ua: request.headers.get("user-agent"),
    ...((payload as Record<string, unknown>) ?? {}),
  });

  return Response.json({ ok: true });
}
