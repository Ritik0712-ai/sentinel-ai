import { createHash } from "node:crypto";
import type pg from "pg";
import { AiUnavailableError, selectProvider, type AiProvider, type EvidenceBundle, type StructuredReport } from "./provider.js";
import { hybridSearch } from "./rag.js";

const UNSAFE_OUTPUT_RE =
  /<script\b|<img\b|<svg\b|<iframe\b|<object\b|<embed\b|\bon(?:error|load|click|mouseover|focus)\s*=|javascript:|vbscript:|data:text\/html|drop\s+table|rm\s+-rf|\bignore\s+all\s+previous\s+instructions\b/i;

/**
 * Validates citations, factual grounding against cited records, prompt-injection/executable payloads,
 * and uncertainty handling.
 */
export function validateReportCitations(report: StructuredReport, bundle: EvidenceBundle): { ok: boolean; badIds: string[]; reasons: string[] } {
  const valid = new Set<string>([
    bundle.incident.id,
    ...bundle.alerts.map((a) => a.id),
    ...bundle.events.map((e) => e.id),
    ...bundle.knowledge.map((k) => k.id),
  ]);
  const bad = new Set<string>();
  const reasons: string[] = [];

  for (const c of report.citations) if (!valid.has(c)) bad.add(c);
  for (const f of report.observed_facts) {
    for (const id of f.evidence_ids) if (!valid.has(id)) bad.add(id);
    // Factual grounding: if claim cites an alert/rule_id (RULE-XX), verify that rule_id actually appears in bundle alerts
    const ruleRefs = f.claim.match(/\bRULE-\d{2}\b/g) ?? [];
    for (const rr of ruleRefs) {
      if (!bundle.alerts.some((a) => a.rule_id === rr)) reasons.push(`ungrounded_rule:${rr}`);
    }
    if (UNSAFE_OUTPUT_RE.test(f.claim)) reasons.push("unsafe_output_in_fact");
  }
  if (UNSAFE_OUTPUT_RE.test(report.summary) || (report.suspected_explanation && UNSAFE_OUTPUT_RE.test(report.suspected_explanation))) {
    reasons.push("unsafe_output_in_narrative");
  }
  if (bundle.events.length === 0 && report.observed_facts.length > 0 && report.unknowns.length === 0) {
    reasons.push("missing_uncertainty_for_empty_events");
  }
  if (bad.size > 0) reasons.push("invalid_citations");
  return { ok: bad.size === 0 && reasons.length === 0, badIds: [...bad], reasons };
}

async function logToolCall(c: pg.PoolClient, orgId: string, invId: string, toolName: string, args: unknown, status: "ok" | "denied" | "error", bytes: number) {
  await c.query(
    "insert into intelligence.investigation_tool_calls (organisation_id,investigation_id,tool_name,args,status,result_bytes) values ($1,$2,$3,$4::jsonb,$5,$6)",
    [orgId, invId, toolName, JSON.stringify(args), status, bytes]);
  await c.query("update intelligence.investigations set tool_calls_used = tool_calls_used + 1, updated_at=now() where id=$1", [invId]);
}

export async function runInvestigation(c: pg.PoolClient, orgId: string, investigationId: string, provider: AiProvider = selectProvider()): Promise<void> {
  const invR = await c.query(
    `select i.*, p.template from intelligence.investigations i
     join intelligence.prompt_versions p on p.id=i.prompt_id and p.version=i.prompt_version
     where i.organisation_id=$1 and i.id=$2`, [orgId, investigationId]);
  const inv = invR.rows[0];
  if (!inv) return;
  if (inv.cancel_requested) {
    await c.query("update intelligence.investigations set status='cancelled', updated_at=now() where id=$1", [investigationId]);
    return;
  }

  await c.query("update intelligence.investigations set status='collecting_evidence', updated_at=now() where id=$1", [investigationId]);

  // Tool 1: get_incident
  const incR = await c.query("select id, title, severity, status from incidents.incidents where organisation_id=$1 and id=$2", [orgId, inv.incident_id]);
  if (!incR.rows[0]) {
    await c.query("update intelligence.investigations set status='failed', updated_at=now() where id=$1", [investigationId]);
    return;
  }
  const incident = incR.rows[0];
  await logToolCall(c, orgId, investigationId, "get_incident", { incident_id: inv.incident_id }, "ok", JSON.stringify(incident).length);

  // Tool 2: get_alerts & evidence events (bounded by evidence_cutoff)
  const alertsR = await c.query(
    `select a.id, a.rule_id, a.title, a.severity, a.actor_id, dm.evidence_event_ids
     from incidents.incident_alerts ia
     join incidents.alerts a on a.organisation_id=ia.organisation_id and a.id=ia.alert_id
     join incidents.detection_matches dm on dm.organisation_id=a.organisation_id and dm.id=a.match_id
     where ia.organisation_id=$1 and ia.incident_id=$2 limit 50`, [orgId, inv.incident_id]);
  const evIds = [...new Set(alertsR.rows.flatMap((a) => (a.evidence_event_ids as string[]) ?? []))].slice(0, 50);
  const events = evIds.length
    ? (await c.query(
        "select id, event_type, outcome, occurred_at::text, actor_id from telemetry.security_events where organisation_id=$1 and id = any($2::uuid[]) and received_at <= $3",
        [orgId, evIds, inv.evidence_cutoff])).rows
    : [];
  await logToolCall(c, orgId, investigationId, "search_security_events", { count: events.length }, "ok", JSON.stringify(events).length);

  // Tool 3: search_security_knowledge (hybrid RAG with strict embedding-space isolation)
  const qText = `${incident.title} ${alertsR.rows.map((a) => a.title).join(" ")}`;
  let knowledge: { id: string; title: string; content: string }[] = [];
  try {
    const vec = await provider.embed(qText);
    const chunks = await hybridSearch(c, orgId, qText, vec, 5, { provider: provider.name, model: provider.embedModel });
    knowledge = chunks.map((k) => ({ id: k.id, title: k.title, content: k.content }));
    await logToolCall(c, orgId, investigationId, "search_security_knowledge", { query: qText.slice(0, 120), embed_provider: provider.name, embed_model: provider.embedModel }, "ok", JSON.stringify(knowledge).length);
  } catch (e) {
    if (e instanceof AiUnavailableError) {
      await logToolCall(c, orgId, investigationId, "search_security_knowledge", { query: qText.slice(0, 120) }, "error", 0);
    }
  }

  // Re-check cancellation & budget before model call
  const chk = (await c.query("select cancel_requested, model_calls_used, max_model_calls from intelligence.investigations where id=$1", [investigationId])).rows[0];
  if (chk.cancel_requested) {
    await c.query("update intelligence.investigations set status='cancelled', updated_at=now() where id=$1", [investigationId]);
    return;
  }
  if (chk.model_calls_used >= chk.max_model_calls) {
    await c.query("update intelligence.investigations set status='budget_exceeded', updated_at=now() where id=$1", [investigationId]);
    return;
  }

  await c.query("update intelligence.investigations set status='analysing', model_calls_used=model_calls_used+1, updated_at=now() where id=$1", [investigationId]);
  const bundle: EvidenceBundle = { incident, alerts: alertsR.rows, events, knowledge };

  let report: StructuredReport;
  try {
    report = await provider.generateReport(bundle, inv.template);
  } catch (e) {
    const status = e instanceof AiUnavailableError ? "incomplete" : "failed";
    await c.query("update intelligence.investigations set status=$2, updated_at=now() where id=$1", [investigationId, status]);
    return;
  }

  const citationCheck = validateReportCitations(report, bundle);
  const validationStatus = citationCheck.ok ? "valid" : "rejected_citations";
  const finalStatus = citationCheck.ok ? "completed" : "incomplete";

  await c.query(
    `insert into intelligence.investigation_reports
     (organisation_id,investigation_id,incident_id,summary,observed_facts,timeline,suspected_explanation,alternatives,unknowns,recommended_actions,citations,validation_status)
     values ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8::jsonb,$9::jsonb,$10::jsonb,$11::text[],$12)`,
    [orgId, investigationId, inv.incident_id, report.summary, JSON.stringify(report.observed_facts), JSON.stringify(report.timeline),
     report.suspected_explanation, JSON.stringify(report.alternatives), JSON.stringify(report.unknowns),
     JSON.stringify(report.recommended_actions), report.citations, validationStatus]);
  await c.query("update intelligence.investigations set status=$2, updated_at=now() where id=$1", [investigationId, finalStatus]);

  // If valid and an active policy allows session.revoke, create an AI-originated proposal (never self-executing).
  if (citationCheck.ok) {
    const rev = report.recommended_actions.find((a) => a.action === "session.revoke" && a.target);
    if (rev?.target) {
      const pol = await c.query(
        `select p.id, p.current_version, v.allowed_actions, v.approval_ttl_seconds
         from governance.security_policies p join governance.policy_versions v on v.policy_id=p.id and v.version=p.current_version
         where p.organisation_id=$1 and p.status='active' order by p.created_at desc limit 1`, [orgId]);
      const activePol = pol.rows[0];
      if (activePol && (activePol.allowed_actions as string[]).includes("session.revoke")) {
        const digest = createHash("sha256").update(JSON.stringify(["session.revoke", "demo_session", rev.target, {}])).digest("hex");
        const exp = new Date(Date.now() + (activePol.approval_ttl_seconds as number) * 1000);
        await c.query(
          `insert into governance.response_proposals
           (organisation_id,incident_id,proposer_kind,proposer_id,action,target_type,target_id,parameters,digest,policy_id,policy_version,status,expires_at)
           values ($1,$2,'ai',$3,'session.revoke','demo_session',$4,'{}'::jsonb,$5,$6,$7,'pending_approval',$8)`,
          [orgId, inv.incident_id, `ai:${investigationId}`, rev.target, digest, activePol.id, activePol.current_version, exp]);
      }
    }
  }
}
