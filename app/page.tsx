import type { Metadata } from "next";
import { SpfDashboard } from "@/components/SpfDashboard";

export const metadata: Metadata = {
  title: "SenderStack — SPF Technology Inventory",
  description:
    "Trace SPF records, identify authorized email tools, and keep a dated inventory for every domain.",
};

export default function Home() {
  return <SpfDashboard />;
}
