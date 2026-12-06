import "./globals.css";
import "./landing.css";
export const metadata = { title: "Sentinel AI — Detect. Understand. Respond." };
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
