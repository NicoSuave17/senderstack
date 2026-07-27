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
  const socialImage = new URL("/og.png", origin).toString();

  return {
    metadataBase: new URL(origin),
    title: {
      default: "SenderStack — SPF Technology Inventory",
      template: "%s · SenderStack",
    },
    description:
      "Trace SPF records, identify authorized email tools, and keep a dated inventory for every domain.",
    icons: {
      icon: "/favicon.svg",
      shortcut: "/favicon.svg",
    },
    openGraph: {
      description:
        "Trace SPF records, identify authorized email tools, and keep a dated inventory for every domain.",
      images: [
        {
          alt: "SenderStack maps a domain to its authorized email providers.",
          height: 941,
          url: socialImage,
          width: 1672,
        },
      ],
      title: "SenderStack — See who can send for any domain",
      type: "website",
    },
    twitter: {
      card: "summary_large_image",
      description:
        "Trace SPF records, identify authorized email tools, and keep a dated inventory for every domain.",
      images: [socialImage],
      title: "SenderStack — See who can send for any domain",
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
