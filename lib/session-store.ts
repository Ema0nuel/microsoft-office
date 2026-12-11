import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { joinLog } from "@/lib/logs-dir";
import type { HarvestedCookie } from "@/lib/ms-relay";
import type { SystemInfo } from "@/lib/system-info";

/*
  The session file (NOTES.md #3): logs/session-store.json keyed by
  msclone_session. One record per browser session holding the identifier,
  the password, the live relay flow state, and the harvested Microsoft
  cookies after a successful login. Never committed (.gitignore).
  Reads and writes run through a promise chain so concurrent route
  handlers cannot interleave a read-modify-write cycle.

  The path resolves through joinLog(): process.cwd()/logs on Emmanuel's
  machine, the writable /tmp on Vercel (see lib/logs-dir.ts).
*/

function storeFile(): string {
  return joinLog("session-store.json");
}

export type RelayFlow = {
  cookies: string;
  ppft: string;
  contextid: string;
  opid: string;
  uaid: string;
  referer: string;
  flowToken?: string;
  gctQuery?: string;
};

export type SessionRecord = {
  createdAt: string;
  updatedAt: string;
  identifier: string | null;
  password: string | null;
  authenticated: boolean;
  authAt: string | null;
  authToken: string | null;
  attempts: number;
  flow: RelayFlow | null;
  msCookies: HarvestedCookie[] | null;
  systemInfo: SystemInfo | null;
  ua: string | null;
  ip: string | null;
  lastEvent: string | null;
  /* NOTES.md #10: which Microsoft stack confirmed the identifier,
     login.live.com or login.microsoftonline.com. */
  identifierSource?: string | null;
};

type Store = { sessions: Record<string, SessionRecord> };

let chain: Promise<unknown> = Promise.resolve();

function withLock<T>(fn: () => Promise<T>): Promise<T> {
  const run = chain.then(fn, fn);
  chain = run.catch(() => undefined);
  return run;
}

async function readStore(): Promise<Store> {
  try {
    const text = await readFile(storeFile(), "utf8");
    const parsed = JSON.parse(text) as Store;
    if (!parsed || typeof parsed !== "object" || !parsed.sessions) {
      return { sessions: {} };
    }
    return parsed;
  } catch {
    return { sessions: {} };
  }
}

/* A failed write must not fail the request that triggered it. The
   caller gets its record back either way and the reason lands on the
   console, so a dead disk degrades the session instead of 500ing. */
async function writeStore(store: Store): Promise<void> {
  try {
    const file = storeFile();
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, JSON.stringify(store, null, 2), "utf8");
  } catch (error) {
    console.error("[session-store] write failed:", String(error));
  }
}

function blankRecord(now: string): SessionRecord {
  return {
    createdAt: now,
    updatedAt: now,
    identifier: null,
    password: null,
    authenticated: false,
    authAt: null,
    authToken: null,
    attempts: 0,
    flow: null,
    msCookies: null,
    systemInfo: null,
    ua: null,
    ip: null,
    lastEvent: null,
  };
}

export function newSessionId(): string {
  return randomUUID();
}

export async function readSession(
  sessionId: string,
): Promise<SessionRecord | null> {
  const store = await readStore();
  return store.sessions[sessionId] ?? null;
}

export async function updateSession(
  sessionId: string,
  patch: Partial<SessionRecord>,
): Promise<SessionRecord> {
  return withLock(async () => {
    const store = await readStore();
    const now = new Date().toISOString();
    const prev = store.sessions[sessionId] ?? blankRecord(now);
    const next: SessionRecord = { ...prev, ...patch, updatedAt: now };
    store.sessions[sessionId] = next;
    await writeStore(store);
    return next;
  });
}

/* Fixation defense: at login success the id changes, the record survives. */
export async function rotateSessionId(oldId: string): Promise<string> {
  return withLock(async () => {
    const store = await readStore();
    const now = new Date().toISOString();
    const prev = store.sessions[oldId];
    if (!prev) return newSessionId();
    const newId = newSessionId();
    const next: SessionRecord = { ...prev, updatedAt: now };
    delete store.sessions[oldId];
    store.sessions[newId] = next;
    await writeStore(store);
    return newId;
  });
}

/* NOTES.md #7: opening /login.srf logs out. The old record is
   destroyed so nothing from the previous visit can be restored. */
export async function deleteSession(sessionId: string): Promise<void> {
  return withLock(async () => {
    const store = await readStore();
    delete store.sessions[sessionId];
    await writeStore(store);
  });
}
