import type { Metadata } from "next";
import { AuthShell } from "@/components/auth-shell";
import { MessageBar } from "@/components/message-bar";

/*
  Post-sign-in landing page. The real redirect target comes later
  (PRODUCT.md capability #4); this slice is the placeholder panel:
  the same light/dark background shell plus the success message box.
  Auth logic (redirect here only after credentials + cookie) lands
  with the auth slice.
*/
export const metadata: Metadata = {
  title: "Home",
  description: "Signed in to your Microsoft account",
};

export default function HomePage() {
  return (
    <AuthShell>
      <MessageBar>Your sign-in has been successful.</MessageBar>
    </AuthShell>
  );
}
