"use client";
import { useState, use } from "react";
import Link from "next/link";
import { api } from "../../../lib/api";
export default function Invite({ params }: { params: Promise<{ token: string }> }) {
  const { token } = use(params); const [msg, setMsg] = useState("");
  async function accept() {
    const r = await api("POST", "/api/v1/invitations/accept", { token });
    if (r.ok) { location.href = `/app/${r.data.organisationId}`; return; }
    if (r.status === 401) { location.href = "/signin"; return; }
    setMsg(r.status === 410 ? "This invitation has expired or is no longer valid." : "This invitation is not available for your account.");
  }
  return (<main><h1>Workspace invitation</h1>
    <div className="card"><p>Sign in with the invited email address, then accept.</p><button onClick={accept}>Accept invitation</button>
    <p role="alert" className="err">{msg}</p><p><Link href="/signin">Sign in</Link></p></div></main>);
}
