import type pg from "pg";
import { AiUnavailableError, selectProvider, type AiProvider, type EvidenceBundle, type StructuredReport } from "./provider.js";
import { hybridSearch } from "./rag.js";

/** Validates that every cited ID actually exists in the permitted evidence bundle returned during this run. */
export function validateReportCitations(report: StructuredReport, bundle: EvidenceBundle): { ok: boolean; badIds: string[] } {
  const valid = new Set<string>([
    bundle.incident.id,
    ...bundle.alerts.map((a) => a.id),
    ...bundle.events.map((e) => e.id),
    ...bundle.knowledge.map((k) => k.id),
  ]);
  const bad = new Set<string>();
  for (const c of report.citations) if (!valid.has(c)) bad.add(c);
  for (const f of report.observed_facts) {
    for (const id of f.evidence_ids) if (!valid.has(id)) bad.add(id);
  }
  return { ok: bad.size === 0, badIds: [...bad] };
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

  // Tool 3: search_security_knowledge (hybrid RAG)
  const qText = `${incident.title} ${alertsR.rows.map((a) => a.title).join(" ")}`;
  let knowledge: { id: string; title: string; content: string }[] = [];
  try {
    const vec = await provider.embed(qText);
    const chunks = await hybridSearch(c, orgId, qText, vec, 5);
    knowledge = chunks.map((k) => ({ id: k.id, title: k.title, content: k.content }));
    await logToolCall(c, orgId, investigationId, "search_security_knowledge", { query: qText.slice(0, 120) }, "ok", JSON.stringify(knowledge).length);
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
}
