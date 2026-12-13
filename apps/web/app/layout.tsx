import type { Metadata } from "next";
import "./globals.css";
import "./landing.css";

export const metadata: Metadata = {
  title: "Sentinel AI — Detect. Understand. Respond.",
  description:
    "AI-native application security operations platform with deterministic threat detection, Hybrid RAG intelligence, and human-governed response.",
  applicationName: "Sentinel AI",
  icons: {
    icon: [
      { url: "/favicon-32x32.png", sizes: "32x32", type: "image/png" },
      { url: "/favicon-16x16.png", sizes: "16x16", type: "image/png" },
    ],
    apple: [
      { url: "/apple-touch-icon.png", sizes: "180x180", type: "image/png" },
    ],
  },
};
export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: `try{var t=localStorage.getItem("sentinel_theme");if(t==="dark"||t==="light")document.documentElement.setAttribute("data-theme",t);}catch{}` }} />
      </head>
      <body>{children}</body>
    </html>
  );
}
