import type { Metadata } from "next";
import { SpfDashboard } from "@/components/SpfDashboard";

export const metadata: Metadata = {
  title: "SenderStack — DNS Technology Intelligence",
  description:
    "Identify a domain's email, infrastructure, SaaS, and security stack from public DNS.",
};

export default function Home() {
  return <SpfDashboard />;
}
