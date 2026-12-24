"use client";
import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronRight,
  Copy,
  ExternalLink,
  Info,
  X,
} from "lucide-react";

export interface BreadcrumbItem {
  label: string;
  href?: string;
}

export function PageHeader({
  breadcrumbs,
  title,
  subtitle,
  badge,
  actions,
}: {
  breadcrumbs?: BreadcrumbItem[];
  title: React.ReactNode;
  subtitle?: React.ReactNode;
  badge?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <header className="page-header">
      <div className="page-header-main">
        {breadcrumbs && breadcrumbs.length > 0 && (
          <nav className="breadcrumbs" aria-label="Breadcrumb">
            {breadcrumbs.map((bc, idx) => (
              <React.Fragment key={`${bc.label}-${idx}`}>
                {idx > 0 && <ChevronRight size={13} aria-hidden="true" />}
                {bc.href ? (
                  <Link href={bc.href} className="breadcrumb-link">
                    {bc.label}
                  </Link>
                ) : (
                  <span className="breadcrumb-current">{bc.label}</span>
                )}
              </React.Fragment>
            ))}
          </nav>
        )}
        <div className="page-header-title-row">
          <h1>{title}</h1>
          {badge}
        </div>
        {subtitle && <p className="page-header-sub">{subtitle}</p>}
      </div>
      {actions && <div className="page-header-actions">{actions}</div>}
    </header>
  );
}

export function MetricCard({
  label,
  value,
  subtext,
  icon,
  tone = "default",
}: {
  label: string;
  value: React.ReactNode;
  subtext?: string;
  icon?: React.ReactNode;
  tone?: "default" | "accent" | "ok" | "warn" | "high" | "crit";
}) {
  return (
    <div className="metric-card" data-tone={tone}>
      <div className="metric-top">
        <span className="metric-label">{label}</span>
        {icon && <span className="metric-icon" aria-hidden="true">{icon}</span>}
      </div>
      <div className="metric-value">{value}</div>
      {subtext && <div className="metric-sub">{subtext}</div>}
    </div>
  );
}

export function SeverityBadge({ severity }: { severity?: string | null }) {
  const s = (severity ?? "info").toLowerCase();
  const cls =
    s === "critical" || s === "p0"
      ? "badge-crit"
      : s === "high" || s === "p1"
        ? "badge-high"
        : s === "medium" || s === "p2"
          ? "badge-med"
          : s === "low" || s === "p3"
            ? "badge-low"
            : "badge-neutral";
  return (
    <span className={`badge ${cls}`}>
      <span className="badge-dot" aria-hidden="true" />
      {s.toUpperCase()}
    </span>
  );
}

export function StatusBadge({ status, label }: { status?: string | null; label?: string }) {
  const s = (status ?? "unknown").toLowerCase();
  const cls =
    ["active", "healthy", "resolved", "approved", "verified", "sent", "completed", "executed", "owner"].includes(s)
      ? "badge-ok"
      : ["open", "pending_approval", "pending", "stale", "paused", "warning", "degraded", "recommendation_only", "acknowledged", "in_progress"].includes(s)
        ? "badge-med"
        : ["critical", "revoked", "failed", "offline", "rejected", "error", "disabled", "overdue"].includes(s)
          ? "badge-crit"
          : ["admin", "security_manager", "analyst", "developer", "info", "synthetic_lab"].includes(s)
            ? "badge-info"
            : "badge-neutral";
  const text = label ?? s.replace(/_/g, " ");
  return (
    <span className={`badge ${cls}`} style={{ textTransform: "capitalize" }}>
      <span className="badge-dot" aria-hidden="true" />
      {text}
    </span>
  );
}

function sanitizeHref(raw: string, external: boolean): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (external) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.toString();
      }
      return null;
    } catch {
      return null;
    }
  }
  // Internal routes must be relative single-slash paths (blocks javascript:, data:, vbscript:, and protocol-relative // redirects).
  if (trimmed.startsWith("/") && !trimmed.startsWith("//") && !trimmed.includes("\\")) {
    return trimmed;
  }
  return null;
}

export function ActionLink({
  href,
  children,
  external = false,
  className = "",
}: {
  href: string;
  children: React.ReactNode;
  external?: boolean;
  className?: string;
}) {
  const safe = sanitizeHref(href, external);
  if (!safe) {
    return <span className={`action-link muted ${className}`}>{children}</span>;
  }
  if (external) {
    return (
      <a
        href={safe}
        target="_blank"
        rel="noopener noreferrer"
        className={`action-link ext-link ${className}`}
      >
        <span>{children}</span>
        <ExternalLink size={13} aria-hidden="true" />
      </a>
    );
  }
  return (
    <Link href={safe} className={`action-link ${className}`}>
      <span>{children}</span>
      <ArrowRight size={13} aria-hidden="true" />
    </Link>
  );
}

export function ModuleShortcutBar({
  items,
}: {
  items: Array<{ href: string; label: string; icon: React.ReactNode }>;
}) {
  return (
    <div className="module-grid">
      {items.map((item) => (
        <Link key={item.href} href={item.href} className="module-tile">
          {item.icon}
          <span>{item.label}</span>
          <ArrowRight size={13} className="module-arrow" aria-hidden="true" />
        </Link>
      ))}
    </div>
  );
}

export function StatusBanner({
  tone = "info",
  title,
  children,
  action,
  role = "status",
}: {
  tone?: "info" | "warn" | "error" | "success";
  title?: string;
  children: React.ReactNode;
  action?: React.ReactNode;
  role?: "status" | "alert" | "note";
}) {
  const Icon =
    tone === "error"
      ? AlertCircle
      : tone === "warn"
        ? AlertTriangle
        : tone === "success"
          ? CheckCircle2
          : Info;
  return (
    <div className={`banner banner-${tone}`} role={role}>
      <div className="banner-lead">
        <Icon size={16} aria-hidden="true" />
        <div>
          {title && <div className="banner-title">{title}</div>}
          <div className="banner-body">{children}</div>
        </div>
      </div>
      {action && <div>{action}</div>}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: React.ReactNode;
  title: string;
  description?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="empty-state">
      {icon && <div className="empty-state-icon" aria-hidden="true">{icon}</div>}
      <div className="empty-state-title">{title}</div>
      {description && <div className="empty-state-desc">{description}</div>}
      {action && <div style={{ marginTop: 6 }}>{action}</div>}
    </div>
  );
}

export function LoadingSkeleton({ variant = "page" }: { variant?: "cards" | "table" | "page" }) {
  if (variant === "cards") {
    return (
      <div className="kpi-grid" aria-busy="true" aria-label="Loading metrics">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="skeleton" style={{ height: 88 }} />
        ))}
      </div>
    );
  }
  if (variant === "table") {
    return (
      <div className="col" aria-busy="true" aria-label="Loading records">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="skeleton" style={{ height: 38 }} />
        ))}
      </div>
    );
  }
  return (
    <div className="col" style={{ gap: 14 }} aria-busy="true" aria-label="Loading page">
      <div className="skeleton" style={{ height: 52, width: "60%" }} />
      <div className="kpi-grid">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="skeleton" style={{ height: 86 }} />
        ))}
      </div>
      <div className="skeleton" style={{ height: 180 }} />
    </div>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      /* clipboard denied */
    }
  }
  return (
    <button type="button" className="sec btn-sm" onClick={handleCopy} aria-label={label}>
      {copied ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
      <span>{copied ? "Copied" : label}</span>
    </button>
  );
}

export function CodeBlock({
  code,
  label = "Snippet",
}: {
  code: string;
  label?: string;
}) {
  return (
    <div className="code-block-wrap">
      <div className="code-block-head">
        <span>{label}</span>
        <CopyButton text={code} label="Copy" />
      </div>
      <pre className="code-block-pre">
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = "Confirm",
  danger = false,
  onConfirm,
  onCancel,
  children,
}: {
  open: boolean;
  title: string;
  description?: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
  children?: React.ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCancel();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onCancel]);

  if (!open) return null;
  return (
    <div className="modal-backdrop" onClick={onCancel}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="modal-dialog"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="card-title-row">
          <h3 style={{ margin: 0 }}>{title}</h3>
          <button type="button" className="ghost btn-icon" onClick={onCancel} aria-label="Close dialog">
            <X size={16} />
          </button>
        </div>
        {description && <p className="sub" style={{ marginBottom: 12 }}>{description}</p>}
        {children}
        <div className="btn-group" style={{ justifyContent: "flex-end", width: "100%", marginTop: 16 }}>
          <button type="button" className="sec" onClick={onCancel}>Cancel</button>
          <button type="button" className={danger ? "danger" : ""} onClick={onConfirm}>
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
