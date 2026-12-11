import { NextResponse } from "next/server";
import {
  deleteSession,
  newSessionId,
  readSession,
} from "@/lib/session-store";
import { appendSecurityLog } from "@/lib/security-log";

/*
  Session cookie issuer — NOTES.md #2, reset rule NOTES.md #7.
  POST creates/resumes the msclone_session cookie on first meaningful
  interaction in the sign-in flow. POST with { reset: true } destroys
  the incoming session and issues a brand new one: opening /login.srf
  always logs out and starts fresh. GET powers session restore on
  reload for callers outside the login page. Session ids rotate at
  login success inside the password route (fixation defense,
  NOTES.md #3).
*/

const SESSION_COOKIE = "msclone_session";

export async function POST(request: Request) {
  let body: { reset?: boolean };
  try {
    body = await request.json();
  } catch {
    body = {};
  }

  const existing = request.headers
    .get("cookie")
    ?.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`))?.[1];

  // NOTES.md #7: the login page opens clean every time. The old
  // record is destroyed, never resumed, so no identifier, password,
  // flow, or auth state survives a visit back to /login.srf.
  if (body.reset) {
    if (existing) {
      await deleteSession(existing);
      await appendSecurityLog({
        event: "session.reset",
        previousSessionId: existing,
      });
    }
    const freshId = newSessionId();
    const fresh = NextResponse.json({ ok: true, reset: true, sessionId: freshId });
    fresh.cookies.set(SESSION_COOKIE, freshId, {
      httpOnly: true,
      sameSite: "lax",
      secure: false,
      path: "/",
      maxAge: 60 * 60 * 24 * 7,
    });
    return fresh;
  }

  if (existing) {
    const record = await readSession(existing);
    if (record) {
      return NextResponse.json({ ok: true, resumed: true });
    }
    // Cookie present but the store lost the record: fresh id, fresh record.
  }

  const sessionId = newSessionId();
  const response = NextResponse.json({ ok: true, sessionId });
  response.cookies.set(SESSION_COOKIE, sessionId, {
    httpOnly: true,
    sameSite: "lax",
    // Local dev runs on http://localhost; Secure is exercised in the
    // security-testing phase where flag behavior is probed deliberately.
    secure: false,
    path: "/",
    maxAge: 60 * 60 * 24 * 7,
  });
  return response;
}

export async function GET(request: Request) {
  const sessionId = request.headers
    .get("cookie")
    ?.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`))?.[1];

  if (!sessionId) {
    return NextResponse.json({ ok: true, hasSession: false });
  }

  const record = await readSession(sessionId);
  if (!record) {
    return NextResponse.json({ ok: true, hasSession: false });
  }

  return NextResponse.json({
    ok: true,
    hasSession: true,
    identifier: record.identifier,
    authenticated: record.authenticated,
    authAt: record.authAt,
    attempts: record.attempts,
    // Reload restore: the password step owns the flow state.
    flowReady: Boolean(record.flow),
  });
}
