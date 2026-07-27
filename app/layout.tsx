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
      default: "SenderStack — Public Domain and Email Intelligence",
      template: "%s · SenderStack",
    },
    description:
      "Build dated, evidence-backed domain and email exposure reports from free public records, with explicit source coverage and complete exports.",
    icons: {
      icon: "/favicon.svg",
      shortcut: "/favicon.svg",
    },
    openGraph: {
      description:
        "Map public infrastructure, software, security posture, email exposure, and history with clear evidence and source coverage.",
      images: [
        {
          alt: "SenderStack maps domain and email evidence with clear source coverage.",
          height: 910,
          url: socialImage,
          width: 1729,
        },
      ],
      title: "SenderStack — Public evidence. Clear coverage.",
      type: "website",
    },
    twitter: {
      card: "summary_large_image",
      description:
        "Map public infrastructure, software, security posture, email exposure, and history with clear evidence and source coverage.",
      images: [socialImage],
      title: "SenderStack — Public evidence. Clear coverage.",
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
