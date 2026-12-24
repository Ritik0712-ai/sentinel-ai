"use client";
import React from "react";
import Link from "next/link";
import { Shield } from "lucide-react";
import { ThemeToggle } from "../AppShell";

export function AuthShell({
  title,
  subtitle,
  children,
  footer,
}: {
  title: string;
  subtitle?: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
}) {
  return (
    <div className="auth-shell">
      <header className="auth-topbar">
        <Link href="/" className="brand-mark">
          <span className="brand-icon" aria-hidden="true">
            <Shield size={16} />
          </span>
          <span className="brand-text">Sentinel AI</span>
        </Link>
        <ThemeToggle compact />
      </header>
      <div className="auth-center">
        <div className="auth-card">
          <div className="auth-head">
            <h1>{title}</h1>
            {subtitle && <p className="sub">{subtitle}</p>}
          </div>
          {children}
          {footer && <div className="auth-footer">{footer}</div>}
        </div>
      </div>
    </div>
  );
}
