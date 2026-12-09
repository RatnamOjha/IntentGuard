import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "IntentGuard | Governed Shopping",
  description:
    "Shop with a catalogue-grounded assistant. IntentGuard checks every purchase against your approval, policy, budget and a simulated payment rail.",
  keywords: [
    "financial agents",
    "AI governance",
    "policy enforcement",
    "agent security",
    "hackathon",
  ],
  openGraph: {
    title: "IntentGuard | Governed Shopping",
    description:
      "A catalogue-grounded shopping assistant with customer-approved, policy-governed checkout.",
    images: ["/og.png"],
    type: "website",
  },
  twitter: {
    card: "summary_large_image",
    title: "IntentGuard | Governed Shopping",
    description:
      "Shop with an assistant while IntentGuard keeps purchase permission in your hands.",
    images: ["/og.png"],
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className={`${geistSans.variable} ${geistMono.variable}`}>
        {children}
      </body>
    </html>
  );
}
