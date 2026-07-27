import type { Metadata } from "next";
import { SpfDashboard } from "@/components/SpfDashboard";

export const metadata: Metadata = {
  title: "SenderStack — Public Domain Intelligence",
  description:
    "Understand a domain's infrastructure, software, security, and history from free public evidence.",
};

export default function Home() {
  return <SpfDashboard />;
}
