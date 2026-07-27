import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import { headers } from "next/headers";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export async function generateMetadata(): Promise<Metadata> {
  const requestHeaders = await headers();
  const host =
    requestHeaders.get("x-forwarded-host") ??
    requestHeaders.get("host") ??
    "localhost:3000";
  const protocol =
    requestHeaders.get("x-forwarded-proto") ??
    (host.startsWith("localhost") ? "http" : "https");
  const origin = `${protocol}://${host}`;
  const socialImage = new URL("/og-domain-intelligence.png", origin).toString();

  return {
    metadataBase: new URL(origin),
    title: {
      default: "SenderStack — Domain Technology Intelligence",
      template: "%s · SenderStack",
    },
    description:
      "Build a dated, evidence-backed view of a domain's infrastructure, software, security, history, and business signals from free public records.",
    icons: {
      icon: "/favicon.svg",
      shortcut: "/favicon.svg",
    },
    openGraph: {
      description:
        "Map infrastructure, software, security posture, and public history with zero paid data providers.",
      images: [
        {
          alt: "SenderStack maps a domain to evidence-backed public intelligence.",
          height: 909,
          url: socialImage,
          width: 1731,
        },
      ],
      title: "SenderStack — Reveal the stack behind any domain",
      type: "website",
    },
    twitter: {
      card: "summary_large_image",
      description:
        "Map infrastructure, software, security posture, and public history with zero paid data providers.",
      images: [socialImage],
      title: "SenderStack — Reveal the stack behind any domain",
    },
  };
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body
        className={`${geistSans.variable} ${geistMono.variable} antialiased`}
      >
        {children}
      </body>
    </html>
  );
}
