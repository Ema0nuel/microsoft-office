import { appendFile, mkdir } from "node:fs/promises";
import path from "node:path";

/*
  Single writer for logs/security-log.jsonl. The /api/security-log route
  and the server-side relay both land entries here (CLAUDE.md security
  testing section).
*/

const LOG_DIR = path.join(process.cwd(), "logs");
const LOG_FILE = path.join(LOG_DIR, "security-log.jsonl");

export async function appendSecurityLog(
  entry: Record<string, unknown>,
): Promise<void> {
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    ...entry,
  });
  await mkdir(LOG_DIR, { recursive: true });
  await appendFile(LOG_FILE, line + "\n", "utf8");
}
