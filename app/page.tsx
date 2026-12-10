import { redirect } from "next/navigation";

// The clone's sign-in surface lives at /login.srf, mirroring the real
// endpoint map from CLAUDE.md. Root sends every visitor there.
export default function Home() {
  redirect("/login.srf");
}
