import type { ReactNode } from "react";
import { AuthFooter } from "./auth-footer";

/*
  AuthShell — the page structure measured off the live page:
  full-bleed background image (light/dark per system preference),
  centered card region, footer pinned to the bottom of the viewport.
  Layout is a single screen: 100dvh, no scroll at desktop heights.
*/
export function AuthShell({ children }: { children: ReactNode }) {
  return (
    <div className="relative flex min-h-dvh flex-col overflow-hidden bg-page">
      <div
        aria-hidden="true"
        className="absolute inset-0 bg-[url('/backgrounds/fluent_web_light.svg')] bg-cover bg-center dark:bg-[url('/backgrounds/fluent_web_dark.svg')]"
      />
      <main className="relative z-10 flex flex-1 items-center justify-center px-4">
        {children}
      </main>
      <AuthFooter />
    </div>
  );
}
