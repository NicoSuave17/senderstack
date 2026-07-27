import type { Metadata } from "next";
import { AccountDashboard } from "@/components/AccountDashboard";

export const metadata: Metadata = {
  description:
    "Manage SenderStack GitHub sign-in, scoped API keys, and developer access.",
  title: "Developer account",
};

export default async function AccountPage({
  searchParams,
}: {
  searchParams: Promise<{ error?: string | string[] }>;
}) {
  const query = await searchParams;
  const initialError =
    typeof query.error === "string" ? query.error : query.error?.[0] ?? null;
  return <AccountDashboard initialError={initialError} />;
}
