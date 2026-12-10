import type { Metadata } from "next";
import Link from "next/link";
import { AuthShell } from "@/components/auth-shell";
import { MicrosoftLogo } from "@/components/microsoft-logo";

export const metadata: Metadata = {
  title: "Recover your username",
};

// Forgot-username flow — structure slice.
export default function RecoverUsernamePage() {
  return (
    <AuthShell>
      <div className="w-full max-w-110 rounded-xl bg-surface px-10 pb-10 pt-10 shadow-(--card-shadow)">
        <div className="flex flex-col items-center">
          <MicrosoftLogo />
          <h1 className="mt-8 text-2xl font-semibold leading-8 text-text-primary">
            Recover your username
          </h1>
          <p className="mt-2 text-sm text-text-body">
            We will help you find your username.
          </p>
        </div>
        <p className="mt-8 text-center text-sm text-text-body">
          <Link
            href="/login.srf"
            className="font-semibold text-link hover:underline"
          >
            Back to sign in
          </Link>
        </p>
      </div>
    </AuthShell>
  );
}
