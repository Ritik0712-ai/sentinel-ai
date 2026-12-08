export type EmailCategory =
  | "account_verification"
  | "verification_resend"
  | "password_reset"
  | "workspace_invitation"
  | "security_notification"
  | "critical_incident"
  | "response_approval"
  | "integration_health";

export type EmailTemplateInput =
  | { category: "account_verification"; userName?: string; url: string }
  | { category: "verification_resend"; userName?: string; url: string }
  | { category: "password_reset"; userName?: string; url: string }
  | {
      category: "workspace_invitation";
      orgName?: string;
      role: string;
      inviterEmail?: string;
      expiresIso: string;
      url: string;
    }
  | {
      category: "security_notification";
      orgName?: string;
      eventTitle: string;
      summary: string;
      actorEmail?: string;
      occurredIso?: string;
      url: string;
    }
  | {
      category: "critical_incident";
      orgName: string;
      incidentId: string;
      incidentTitle: string;
      severity: string;
      ruleId?: string;
      environmentName?: string;
      url: string;
    }
  | {
      category: "response_approval";
      orgName: string;
      proposalId: string;
      incidentId: string;
      incidentTitle?: string;
      action: string;
      targetType: string;
      targetId: string;
      expiresIso: string;
      url: string;
    }
  | {
      category: "integration_health";
      orgName: string;
      integrationName: string;
      sourceType?: string;
      healthState: string;
      detail: string;
      url: string;
    };

export interface RenderedEmail {
  category: EmailCategory;
  subject: string;
  html: string;
  text: string;
}

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

interface FrameOptions {
  badge: string;
  badgeBg: string;
  badgeColor: string;
  heading: string;
  lead: string;
  metaRows?: Array<[string, string]>;
  ctaLabel?: string;
  ctaUrl?: string;
  footnote: string;
}

function renderHtmlFrame(opts: FrameOptions): string {
  const metaHtml =
    opts.metaRows && opts.metaRows.length > 0
      ? `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:20px 0;border:1px solid #e2e8f0;border-radius:8px;background-color:#f8fafc;border-collapse:separate;">
          ${opts.metaRows
            .map(
              ([k, v], idx) => `<tr>
              <td style="padding:10px 14px;font-size:12px;font-weight:600;color:#475569;text-transform:uppercase;letter-spacing:0.04em;width:36%;${idx > 0 ? "border-top:1px solid #e2e8f0;" : ""}">${escapeHtml(k)}</td>
              <td style="padding:10px 14px;font-size:13px;color:#0f172a;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;word-break:break-word;${idx > 0 ? "border-top:1px solid #e2e8f0;" : ""}">${escapeHtml(v)}</td>
            </tr>`,
            )
            .join("")}
        </table>`
      : "";

  const ctaHtml =
    opts.ctaLabel && opts.ctaUrl
      ? `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:24px 0 18px;">
          <tr>
            <td align="center" style="border-radius:8px;background-color:#0f766e;">
              <a href="${escapeHtml(opts.ctaUrl)}" target="_blank" rel="noopener noreferrer" style="display:inline-block;padding:12px 22px;font-size:14px;font-weight:700;color:#ffffff;text-decoration:none;border-radius:8px;">
                ${escapeHtml(opts.ctaLabel)}
              </a>
            </td>
          </tr>
        </table>
        <p style="margin:0 0 16px;font-size:12px;line-height:1.55;color:#64748b;word-break:break-all;">
          If the button above does not open, copy and paste this URL into your browser:<br />
          <a href="${escapeHtml(opts.ctaUrl)}" style="color:#0f766e;text-decoration:underline;">${escapeHtml(opts.ctaUrl)}</a>
        </p>`
      : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(opts.heading)}</title>
</head>
<body style="margin:0;padding:0;background-color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#f1f5f9;padding:28px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background-color:#ffffff;border:1px solid #cbd5e1;border-radius:12px;overflow:hidden;">
          <tr>
            <td style="background-color:#0b1118;padding:20px 28px;border-bottom:2px solid #14b8a6;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0">
                <tr>
                  <td style="font-size:18px;font-weight:800;color:#f8fafc;letter-spacing:-0.02em;">
                    <span style="color:#2dd4bf;">&#9670;</span> Sentinel AI
                  </td>
                  <td align="right">
                    <span style="display:inline-block;padding:4px 10px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:0.05em;text-transform:uppercase;background-color:${opts.badgeBg};color:${opts.badgeColor};">
                      ${escapeHtml(opts.badge)}
                    </span>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td style="padding:28px;">
              <h1 style="margin:0 0 12px;font-size:21px;line-height:1.3;color:#0f172a;font-weight:800;">
                ${escapeHtml(opts.heading)}
              </h1>
              <p style="margin:0 0 16px;font-size:14.5px;line-height:1.65;color:#334155;">
                ${escapeHtml(opts.lead)}
              </p>
              ${metaHtml}
              ${ctaHtml}
              <hr style="border:0;border-top:1px solid #e2e8f0;margin:22px 0 16px;" />
              <p style="margin:0;font-size:12.5px;line-height:1.6;color:#64748b;">
                ${escapeHtml(opts.footnote)}
              </p>
            </td>
          </tr>
          <tr>
            <td style="background-color:#f8fafc;padding:14px 28px;border-top:1px solid #e2e8f0;font-size:11.5px;color:#64748b;line-height:1.5;">
              Sentinel AI &middot; Application-Aware Security Operations &amp; Human-Governed Response.<br />
              Never forward authentication or verification links to anyone.
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;
}

export function renderEmailTemplate(input: EmailTemplateInput): RenderedEmail {
  switch (input.category) {
    case "account_verification": {
      const greeting = input.userName ? `Hello ${input.userName}, welcome` : "Welcome";
      const subject = "Verify your Sentinel AI email";
      const text = [
        `${greeting} to Sentinel AI.`,
        "",
        "Confirm your email address to activate your account (link expires in 24 hours):",
        `Verify link: ${input.url}`,
        "",
        "If you did not create a Sentinel AI account, you can safely ignore this email.",
      ].join("\n");
      const html = renderHtmlFrame({
        badge: "Email Verification",
        badgeBg: "#115e59",
        badgeColor: "#ccfbf1",
        heading: "Verify your Sentinel AI email address",
        lead: `${greeting} to Sentinel AI. Confirm your email address below to activate your account and access workspace security operations.`,
        metaRows: [["Link Validity", "24 hours (single-account bound)"]],
        ctaLabel: "Verify Email Address",
        ctaUrl: input.url,
        footnote: "If you did not register for Sentinel AI, no action is required and this account will remain inactive.",
      });
      return { category: input.category, subject, html, text };
    }

    case "verification_resend": {
      const greeting = input.userName ? `Hello ${input.userName}, a` : "A";
      const subject = "Verify your Sentinel AI email";
      const text = [
        `${greeting} fresh verification link was requested for your Sentinel AI account.`,
        "",
        "Confirm your email address using this updated link (expires in 24 hours):",
        `Verify link: ${input.url}`,
        "",
        "If you did not request this email, you can safely ignore it.",
      ].join("\n");
      const html = renderHtmlFrame({
        badge: "Verification Link",
        badgeBg: "#115e59",
        badgeColor: "#ccfbf1",
        heading: "Your fresh Sentinel AI verification link",
        lead: `${greeting} new email verification link was requested for your Sentinel AI registration. Click below to verify your inbox and sign in.`,
        metaRows: [["Link Validity", "24 hours"]],
        ctaLabel: "Verify Email & Continue to Sign In",
        ctaUrl: input.url,
        footnote: "If you did not request a verification resend, you can safely ignore this message.",
      });
      return { category: input.category, subject, html, text };
    }

    case "password_reset": {
      const subject = "Reset your Sentinel AI password";
      const text = [
        "A password reset was requested for your Sentinel AI account.",
        "",
        `Reset link (expires in 30 minutes): ${input.url}`,
        "",
        "Completing a password reset automatically signs out all active sessions.",
        "If you did not request a reset, ignore this email and ensure Two-Factor Authentication (TOTP) is enabled.",
      ].join("\n");
      const html = renderHtmlFrame({
        badge: "Password Reset",
        badgeBg: "#78350f",
        badgeColor: "#fef3c7",
        heading: "Reset your Sentinel AI password",
        lead: "We received a request to reset the password for your Sentinel AI account. For your protection, completing this reset revokes all active sessions.",
        metaRows: [["Expires In", "30 minutes"]],
        ctaLabel: "Choose New Password",
        ctaUrl: input.url,
        footnote: "If you did not request a password reset, do not click the link. Your current password remains unchanged.",
      });
      return { category: input.category, subject, html, text };
    }

    case "workspace_invitation": {
      const ws = input.orgName ? `${input.orgName}` : "a Sentinel AI workspace";
      const subject = input.orgName
        ? `You're invited to ${input.orgName} on Sentinel AI`
        : "You're invited to Sentinel AI";
      const meta: Array<[string, string]> = [
        ["Workspace", ws],
        ["Assigned Role", input.role],
        ["Expires At", input.expiresIso],
      ];
      if (input.inviterEmail) meta.splice(2, 0, ["Invited By", input.inviterEmail]);
      const text = [
        `You have been invited to join ${ws} on Sentinel AI as '${input.role}'.`,
        input.inviterEmail ? `Invited by: ${input.inviterEmail}` : "",
        "",
        `Accept (expires ${input.expiresIso}): ${input.url}`,
        "",
        "Sign in with this exact email address to accept the workspace invitation.",
      ]
        .filter(Boolean)
        .join("\n");
      const html = renderHtmlFrame({
        badge: "Workspace Invitation",
        badgeBg: "#115e59",
        badgeColor: "#ccfbf1",
        heading: `Join ${ws} on Sentinel AI`,
        lead: "You have been invited to collaborate on application security monitoring, incident investigation, and governed response workflows.",
        metaRows: meta,
        ctaLabel: "Review & Accept Invitation",
        ctaUrl: input.url,
        footnote: "Workspace invitations are bound to this exact email address and expire automatically.",
      });
      return { category: input.category, subject, html, text };
    }

    case "security_notification": {
      const subject = `[Sentinel AI Security] ${input.eventTitle}`;
      const ts = input.occurredIso ?? new Date().toISOString();
      const meta: Array<[string, string]> = [["Security Event", input.eventTitle]];
      if (input.orgName) meta.unshift(["Workspace", input.orgName]);
      if (input.actorEmail) meta.push(["Initiated By", input.actorEmail]);
      meta.push(["Timestamp (UTC)", ts]);
      const text = [
        `Sentinel AI Security Notification: ${input.eventTitle}`,
        input.orgName ? `Workspace: ${input.orgName}` : "",
        "",
        input.summary,
        `Timestamp: ${ts}`,
        "",
        `Review security settings & audit trail: ${input.url}`,
      ]
        .filter(Boolean)
        .join("\n");
      const html = renderHtmlFrame({
        badge: "Security Notice",
        badgeBg: "#1e3a8a",
        badgeColor: "#dbeafe",
        heading: input.eventTitle,
        lead: input.summary,
        metaRows: meta,
        ctaLabel: "Review Security Activity",
        ctaUrl: input.url,
        footnote: "You can manage email notification preferences in your Sentinel AI account settings.",
      });
      return { category: input.category, subject, html, text };
    }

    case "critical_incident": {
      const subject = `[CRITICAL] Sentinel AI Incident: ${input.incidentTitle}`;
      const meta: Array<[string, string]> = [
        ["Workspace", input.orgName],
        ["Severity", input.severity.toUpperCase()],
        ["Incident ID", input.incidentId],
      ];
      if (input.environmentName) meta.splice(1, 0, ["Environment", input.environmentName]);
      if (input.ruleId) meta.push(["Detection Rule", input.ruleId]);
      const text = [
        `CRITICAL INCIDENT DETECTED — ${input.orgName}`,
        "",
        `Title: ${input.incidentTitle}`,
        `Severity: ${input.severity.toUpperCase()}`,
        `Incident ID: ${input.incidentId}`,
        input.ruleId ? `Rule: ${input.ruleId}` : "",
        "",
        `Investigate evidence & run AI Copilot: ${input.url}`,
      ]
        .filter(Boolean)
        .join("\n");
      const html = renderHtmlFrame({
        badge: "Critical Incident",
        badgeBg: "#7f1d1d",
        badgeColor: "#fee2e2",
        heading: input.incidentTitle,
        lead: "Sentinel AI deterministic detection correlated a critical-severity application security incident requiring analyst review.",
        metaRows: meta,
        ctaLabel: "Investigate Incident",
        ctaUrl: input.url,
        footnote: "Sentinel AI never executes destructive containment autonomously. Review cited telemetry before proposing any response.",
      });
      return { category: input.category, subject, html, text };
    }

    case "response_approval": {
      const subject = `[Action Required] Response Approval Needed: ${input.action} (${input.orgName})`;
      const meta: Array<[string, string]> = [
        ["Workspace", input.orgName],
        ["Proposed Action", input.action],
        ["Target", `${input.targetType}:${input.targetId}`],
        ["Incident", input.incidentTitle ? `${input.incidentTitle} (${input.incidentId})` : input.incidentId],
        ["Approval Expires", input.expiresIso],
      ];
      const text = [
        `Response Approval Requested — ${input.orgName}`,
        "",
        `Action: ${input.action}`,
        `Target: ${input.targetType}:${input.targetId}`,
        `Proposal ID: ${input.proposalId}`,
        `Expires: ${input.expiresIso}`,
        "",
        `Review proposal & verify TOTP step-up to approve or reject: ${input.url}`,
      ].join("\n");
      const html = renderHtmlFrame({
        badge: "Approval Required",
        badgeBg: "#78350f",
        badgeColor: "#fef3c7",
        heading: `Approval requested for ${input.action}`,
        lead: "A governed security response proposal is awaiting independent human review and TOTP step-up verification before the isolated response worker can execute it.",
        metaRows: meta,
        ctaLabel: "Review & Approve Proposal",
        ctaUrl: input.url,
        footnote: "Separation of duties is enforced: human proposers cannot approve their own response proposals.",
      });
      return { category: input.category, subject, html, text };
    }

    case "integration_health": {
      const stateUpper = input.healthState.toUpperCase();
      const subject = `[Integration Alert] ${input.integrationName} is ${stateUpper} (${input.orgName})`;
      const meta: Array<[string, string]> = [
        ["Workspace", input.orgName],
        ["Integration", input.integrationName],
        ["Health State", stateUpper],
      ];
      if (input.sourceType) meta.splice(2, 0, ["Source Type", input.sourceType]);
      const text = [
        `Integration Health Alert — ${input.orgName}`,
        "",
        `Integration: ${input.integrationName}`,
        `State: ${stateUpper}`,
        `Detail: ${input.detail}`,
        "",
        `Inspect integration health & credentials: ${input.url}`,
      ].join("\n");
      const html = renderHtmlFrame({
        badge: `Integration ${stateUpper}`,
        badgeBg: "#78350f",
        badgeColor: "#fef3c7",
        heading: `Integration '${input.integrationName}' reported ${stateUpper}`,
        lead: input.detail,
        metaRows: meta,
        ctaLabel: "Inspect Integration Health",
        ctaUrl: input.url,
        footnote: "Verify SDK ingestion credentials, heartbeat emission, and dead-letter processing state.",
      });
      return { category: input.category, subject, html, text };
    }
  }
}
