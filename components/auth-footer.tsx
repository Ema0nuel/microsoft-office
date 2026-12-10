/*
  AuthFooter — matches the live page's footer (12px, centered, two lines,
  gap 8px/24px). Per Emmanuel's decision (NOTES.md #1), every link opens the
  ORIGINAL Microsoft page in a NEW TAB instead of a local clone.
*/

const LINKS = [
  { label: "Help and feedback", href: "https://support.microsoft.com/" },
  {
    label: "Terms of use",
    href: "https://www.microsoft.com/servicesagreement/",
  },
  { label: "Privacy and cookies", href: "https://privacy.microsoft.com/" },
] as const;

const LEARN_MORE_HREF =
  "https://go.microsoft.com/fwlink/?LinkID=2281649";

export function AuthFooter() {
  return (
    <footer className="relative z-10 px-4 py-3 text-center text-xs leading-4">
      <nav className="flex flex-wrap items-center justify-center gap-x-6 gap-y-1">
        {LINKS.map((link) => (
          <a
            key={link.label}
            href={link.href}
            target="_blank"
            rel="noopener noreferrer"
            className="text-footer hover:underline focus-visible:underline"
          >
            {link.label}
          </a>
        ))}
      </nav>
      <p className="mt-1 text-footer">
        Use private browsing if this is not your device.{" "}
        <a
          href={LEARN_MORE_HREF}
          target="_blank"
          rel="noopener noreferrer"
          className="text-link hover:underline focus-visible:underline"
        >
          Learn more
        </a>
      </p>
    </footer>
  );
}
