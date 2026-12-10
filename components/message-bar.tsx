import type { ReactNode } from "react";

/*
  Fluent success MessageBar. Metrics verified against microsoft/fluentui
  source (useMessageBarStyles + @fluentui/react-theme tokens), 2026-12-10:
  bg colorStatusSuccessBackground1, full 1px border colorStatusSuccessBorder1,
  radius 4px, min-height 36px, 12px side padding, 8px icon gap, 14px/20px
  text inheriting neutral foreground. Icon is CheckmarkCircleFilled at 20px in
  colorStatusSuccessForeground1. The 440px cap (max-w-110) is our layout
  choice: Fluent defines no max width, the cap keeps the bar in the
  sign-in card's column.
*/
export function MessageBar({ children }: { children: ReactNode }) {
  return (
    <div
      role="status"
      className="message-bar-enter flex min-h-9 w-full max-w-110 items-center gap-2 rounded-sm border border-success-border bg-success-bg px-3 py-2 text-sm leading-5 text-text-primary"
    >
      <svg
        aria-hidden="true"
        viewBox="0 0 24 24"
        width="20"
        height="20"
        className="shrink-0 text-success-icon"
      >
        <circle cx="12" cy="12" r="10" fill="currentColor" />
        <path
          d="M7.8 12.3 10.4 14.9 16.2 9.1"
          fill="none"
          stroke="var(--success-bg)"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      <p>{children}</p>
    </div>
  );
}
