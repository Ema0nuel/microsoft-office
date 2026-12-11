import { appendFile, mkdir } from "node:fs/promises";
import path from "node:path";
import { joinLog } from "@/lib/logs-dir";

/*
  Single writer for logs/security-log.jsonl. The /api/security-log route
  and the server-side relay both land entries here (CLAUDE.md security
  testing section).

  Never throws. A log line is a side effect, so a full disk or a
  read-only filesystem must not turn into a 500 on the request that
  happened to carry the entry. Failures land on the console instead.
*/

export async function appendSecurityLog(
  entry: Record<string, unknown>,
): Promise<void> {
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    ...entry,
  });
  const file = joinLog("security-log.jsonl");
  try {
    await mkdir(path.dirname(file), { recursive: true });
    await appendFile(file, line + "\n", "utf8");
  } catch (error) {
    console.error("[security-log] write failed:", String(error));
  }
}
