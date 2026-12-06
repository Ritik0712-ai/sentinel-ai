"use client";
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { ChevronDown, ExternalLink, Menu, X } from "lucide-react";
import { ThemeToggle } from "../AppShell";

export function SentinelLogoMark({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path
        d="M16 2.5L4.5 7.2V15.4C4.5 22.6 9.4 28.6 16 30C22.6 28.6 27.5 22.6 27.5 15.4V7.2L16 2.5Z"
        fill="rgba(45, 212, 191, 0.14)"
        stroke="var(--acc)"
        strokeWidth="1.8"
      />
      <path
        d="M8.5 16.2H11.8L13.8 11.5L16.4 20.5L18.8 14.2L20.4 16.2H23.5"
        stroke="var(--acc)"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function LandingNavbar() {
  const [prodOpen, setProdOpen] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const dropRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    function onDocClick(e: MouseEvent) {
      if (dropRef.current && !dropRef.current.contains(e.target as Node)) setProdOpen(false);
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setProdOpen(false);
        setMobileOpen(false);
      }
    }
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onKey);
    };
  }, []);

  const productItems = [
    { href: "#product", title: "Platform Overview", desc: "Unified application-aware security operations" },
    { href: "#how-it-works", title: "Interactive Workflow", desc: "11-stage telemetry-to-response walkthrough" },
    { href: "#ai-copilot", title: "Dedicated AI Copilot", desc: "Organisation-aware conversational intelligence" },
    { href: "#features", title: "18 Platform Modules", desc: "Bento overview of every implemented capability" },
    { href: "#walkthrough", title: "Product Walkthrough", desc: "10-tab preview of the actual Sentinel AI UI" },
    { href: "#developers", title: "TypeScript SDK", desc: "Express, Next.js, and durable event receipts" },
  ];

  const mainLinks = [
    { href: "#how-it-works", label: "How It Works" },
    { href: "#ai-intelligence", label: "AI Intelligence" },
    { href: "#features", label: "Features" },
    { href: "#security", label: "Security" },
    { href: "#architecture", label: "Architecture" },
    { href: "#use-cases", label: "Use Cases" },
    { href: "/docs", label: "Documentation" },
  ];

  return (
    <header className="lp-nav">
      <div className="lp-nav-inner">
        <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
          <Link href="/" className="lp-brand" aria-label="Sentinel AI Home">
            <SentinelLogoMark size={28} />
            <span>Sentinel AI</span>
          </Link>

          <nav className="lp-nav-links" aria-label="Primary">
            <div className="lp-dropdown-wrap" ref={dropRef}>
              <button
                type="button"
                className="lp-nav-link"
                aria-expanded={prodOpen}
                aria-haspopup="true"
                onClick={() => setProdOpen((v) => !v)}
              >
                Product <ChevronDown size={14} />
              </button>
              {prodOpen && (
                <div className="lp-dropdown-menu" role="menu">
                  {productItems.map((it) => (
                    <a
                      key={it.href}
                      href={it.href}
                      className="lp-dropdown-item"
                      onClick={() => setProdOpen(false)}
                    >
                      <strong>{it.title}</strong>
                      <span>{it.desc}</span>
                    </a>
                  ))}
                </div>
              )}
            </div>

            {mainLinks.map((l) =>
              l.href.startsWith("/") ? (
                <Link key={l.href} href={l.href} className="lp-nav-link">{l.label}</Link>
              ) : (
                <a key={l.href} href={l.href} className="lp-nav-link">{l.label}</a>
              ),
            )}

            <a
              href="https://github.com/Ritik0712-ai/sentinel-ai"
              target="_blank"
              rel="noopener noreferrer"
              className="lp-nav-link"
            >
              GitHub <ExternalLink size={13} />
            </a>
          </nav>
        </div>

        <div className="lp-nav-actions">
          <div className="lp-hide-sm"><ThemeToggle /></div>
          <Link href="/signin" className="lp-btn-ghost lp-hide-sm">Sign In</Link>
          <a href="#how-it-works" className="lp-btn-secondary lp-hide-sm" style={{ padding: "8px 13px", minHeight: 36, fontSize: 13 }}>
            Explore Demo
          </a>
          <Link href="/signup" className="lp-btn-primary" style={{ padding: "8px 14px", minHeight: 36, fontSize: 13 }}>
            Get Started
          </Link>
          <button
            type="button"
            className="lp-btn-secondary lp-mobile-toggle"
            aria-label={mobileOpen ? "Close navigation menu" : "Open navigation menu"}
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((v) => !v)}
          >
            {mobileOpen ? <X size={18} /> : <Menu size={18} />}
          </button>
        </div>
      </div>

      {mobileOpen && (
        <nav className="lp-mobile-drawer" aria-label="Mobile navigation">
          <a href="#product" className="lp-nav-link" onClick={() => setMobileOpen(false)}>Product Overview</a>
          {mainLinks.map((l) =>
            l.href.startsWith("/") ? (
              <Link key={l.href} href={l.href} className="lp-nav-link" onClick={() => setMobileOpen(false)}>{l.label}</Link>
            ) : (
              <a key={l.href} href={l.href} className="lp-nav-link" onClick={() => setMobileOpen(false)}>{l.label}</a>
            ),
          )}
          <a
            href="https://github.com/Ritik0712-ai/sentinel-ai"
            target="_blank"
            rel="noopener noreferrer"
            className="lp-nav-link"
          >
            GitHub Repository <ExternalLink size={13} />
          </a>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", paddingTop: 8, borderTop: "1px solid var(--line)" }}>
            <ThemeToggle />
            <Link href="/signin" className="lp-btn-secondary" onClick={() => setMobileOpen(false)}>Sign In</Link>
            <a href="#how-it-works" className="lp-btn-secondary" onClick={() => setMobileOpen(false)}>Explore Demo</a>
          </div>
        </nav>
      )}
    </header>
  );
}
