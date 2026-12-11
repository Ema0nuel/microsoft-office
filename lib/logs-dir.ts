import path from "node:path";

/*
  logs/ is writable on Emmanuel's machine. A Vercel function reads from
  a read-only build output and only /tmp survives, so a write to
  process.cwd()/logs throws EROFS and takes the whole route down with
  it (observed on the preview deploy, 2026-12-11: GetCredentialType.srf
  and /api/session answered 500).

  Same folder name, different root: cwd/logs locally, /tmp/msclone-logs
  on Vercel. The Vercel copy is per instance and is gone when the
  instance recycles, which is enough for a preview and never enough for
  a real deployment.

  Every caller goes through joinLog() so the root stays literal in both
  branches. A path.join(logsDir(), name) call site reads as dynamic
  filesystem access to Turbopack, which then traces the whole project
  (public folder included) into the server bundle.
*/
export function joinLog(name: string): string {
  if (process.env.VERCEL) {
    return path.join("/tmp", "msclone-logs", name);
  }
  return path.join(process.cwd(), "logs", name);
}
