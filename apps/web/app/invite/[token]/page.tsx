"use client";
import { useState, use } from "react";
import Link from "next/link";
import { UserPlus } from "lucide-react";
import { api } from "../../../lib/api";
import { AuthShell } from "../../../components/ui/AuthShell";
import { StatusBanner } from "../../../components/ui/Primitives";

export default function Invite({ params }: { params: Promise<{ token: string }> }) {
  const { token } = use(params);
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  async function accept() {
    setBusy(true);
    setMsg("");
    const r = await api("POST", "/api/v1/invitations/accept", { token });
    setBusy(false);
    if (r.ok) { location.href = `/app/${r.data.organisationId}`; return; }
    if (r.status === 401) { location.href = "/signin"; return; }
    setMsg(r.status === 410 ? "This invitation has expired or is no longer valid." : "This invitation is not available for your account.");
  }

  return (
    <AuthShell
      title="Workspace invitation"
      subtitle="Sign in with the invited email address, then accept to join the workspace."
      footer={
        <Link href="/signin" className="action-link">
          Sign in
        </Link>
      }
    >
      {msg && <StatusBanner tone="error" role="alert">{msg}</StatusBanner>}
      <button type="button" disabled={busy} onClick={accept} style={{ width: "100%" }}>
        <UserPlus size={15} aria-hidden="true" />
        <span>{busy ? "Accepting…" : "Accept invitation"}</span>
      </button>
    </AuthShell>
  );
}
