import type {
  Alert, AlertFilters, AlertStatus, Approval, AttackMapping, AttackView, AuditEntry, AuditFilters, AuditVerify, AutonomyLevel,
  ConnectorHealth, Directive, Enrichment, EvaluationRun, Evidence, Health, Hypothesis, Investigation, InvestigationStatus,
  LabScenario, LaunchRequest, LaunchResult, LevelDecision, LoginResponse, Nature, Observable, Plan, PlanStep, Policy,
  PolicyDecision, RawChainRow, Report, RiskClass, Role, Scenario, Stats, SyncResult, TimelineEvent, TimelineView, ToolCall,
  Verdict, KbStats, KbSearchParams, KbSearchResult, KbDocument, AlertContext, CveInfo, Correlation, CorrelationSummary,
  HostVulnerability, ReportReference, ReportDetection, ReportVulnerability, ReportRisk, CorrelationInReport, User,
  Incident, IncidentDetail, PipelineState, PipelineEvent, Ticket, TicketStatus, ReplayInfo, Reference,
} from "@/types/api";
import { ApiError } from "./errors";
import { getBaseUrl, getSession, setSession } from "./settings";

/*
 * Adaptateur de l'API du service (app/api.py, routes /api/*). Il traduit les réponses
 * du serveur dans le modèle de vue de l'interface (src/types/api.ts). Aucune donnée
 * n'est figée ici : politique, budgets, alertes, évaluations… viennent du serveur.
 */

// ---------------------------------------------------------------------------
// Types bruts du serveur
// ---------------------------------------------------------------------------

interface RawMe {
  analyst_id: string; name: string; role: string; max_autonomy: AutonomyLevel; tools: string[];
  can_approve: boolean; can_read_audit: boolean; policy_max_level: AutonomyLevel; default_level: AutonomyLevel;
}
interface RawAlert {
  id: string; received_at: string; source: string; timestamp: string | null; rule_id: string | null; level: number;
  description: string; host: string | null; agent_ip: string | null; mitre: string[]; raw: Record<string, unknown>;
  status: string; investigation_id: string | null; scenario_id: string | null;
}
interface RawBudget { used: number; max: number }
interface RawInv {
  id: string; status: string; verdict: string | null; autonomy_level: AutonomyLevel; analyst_id: string; created_at: string;
  finished_at: string | null; stop_reason: string | null; alert: Record<string, unknown>; alert_id: string | null;
  budget: { steps: RawBudget; tool_calls: RawBudget; tokens: RawBudget; duration_s: RawBudget };
  versions: Record<string, unknown>; autonomy?: { notes?: string[] } | null; scenario?: string | null;
  policy_max_level: AutonomyLevel; pending_approvals: number; pending_approval_list?: RawApproval[];
}
interface RawStep { id: string; objective: string; tool: string; args?: Record<string, unknown>; status: string; result?: string; evidence_ids?: string[] }
type RawChange = string | { change?: string; justification?: string };
interface RawRevision { at?: string; version?: number; mode?: string; rationale?: string; changes?: RawChange[] }
interface RawDirective { at: string; analyst_id: string; type: string; text: string; hypothesis_id?: string | null; pending?: boolean }
interface RawApproval {
  id: number; investigation_id: string; tool: string; args: Record<string, unknown>; justification: string | null;
  risk: string | null; status: string; requested_at: string; decided_at: string | null; analyst_id: string | null; reason: string | null;
}
interface RawAudit {
  seq: number; ts: string; investigation_id: string | null; actor: string; event_type: string; tool: string | null;
  params: unknown; result_hash: string | null; decision: string | null; reason: string | null; duration_ms: number | null;
  details: Record<string, unknown> | null; prev_hash: string; entry_hash: string;
}
interface RawEvidence {
  evidence_id: string; investigation_id: string; audit_seq: number; source: string; tool: string; query: unknown;
  observed_at: string | null; host: string | null; event_type: string | null; summary: string; excerpt: unknown;
  item_hash: string; raw_ref: string | null; flags: string[];
}
interface RawToolCall {
  seq: number; at: string; tool: string; params: Record<string, unknown>; risk: string; status: string; decision: string | null;
  reason: string | null; justification: string | null; items: number | null; duration_ms: number | null; result_hash: string | null;
  evidence_ids: string[]; injection: boolean; approval: { analyst_id?: string; reason?: string } | null; rule: string | null;
}
interface RawEnrichment { source: string; verdict: string; score?: number | null; details: string; evidence_id: string | null }
interface RawObservable {
  type: string; value: string; internal: boolean; first_seen: string | null; evidence_ids: string[]; enrichments: RawEnrichment[];
  verdict: string | null; exposed: boolean; origin: string;
}
interface RawTimeline { timestamp: string; host?: string | null; description: string; kind: string; confidence: number; evidence_ids: string[]; techniques: string[]; technique?: { id: string; name: string; tactics: string[] } | null }
interface RawTechnique { technique_id: string; name: string; tactics: string[]; justification: string; confidence: number; evidence_ids: string[]; fragment_ids?: string[] }
interface RawIoc { type: string; value: string; verdict: string; sources: string[]; evidence_ids: string[] }
interface RawHypothesis { id: string; statement: string; status: string; confidence: number; rationale?: string; invalidated_by?: string }
interface RawReport {
  verdict: string; severity: string; confidence: number; summary: string; timeline: RawTimeline[]; techniques: RawTechnique[];
  iocs: RawIoc[]; impacted_scope: { hosts: string[]; users: string[] }; hypotheses: RawHypothesis[]; recommendations: string[];
  detection_rules: string[]; limitations: string[]; stop_reason: string;
  investigation_steps?: string[]; references?: ReportReference[]; related_detections?: ReportDetection[];
  vulnerabilities?: ReportVulnerability[]; correlation?: CorrelationInReport | null; risk?: ReportRisk | null;
}
interface RawReportEnvelope { investigation_id: string; created_at: string; report: RawReport; markdown: string; validation: Record<string, unknown> }
interface RawEvent { seq: number; type: string; [k: string]: unknown }
interface RawPolicyTool {
  name: string; description: string; risk: string; enabled: boolean; max_calls: number | null; timeout_s: number | null;
  max_window_minutes: number | null; max_results: number | null; allowed_indices: string[] | null; allowed_providers: string[] | null;
  forbid_internal_observables: boolean | null; granted_to_me: boolean;
}
interface RawPolicy {
  version: string; sha256: string; source: string; max_level: AutonomyLevel; default_level: AutonomyLevel;
  levels: { level: AutonomyLevel; name: string; description: string; implemented: boolean; decisions: Record<string, string> }[];
  risk_classes: Record<string, string>; budgets: Policy["budgets"]; approval: { timeout_s?: number };
  privacy: { internal_domains?: string[]; pseudonymize_for_external_llm?: boolean }; tools: RawPolicyTool[];
  external_whitelist: string[]; my_role: Policy["my_role"];
}
interface RawConnector { name: string; role: string; status: string; detail: string; latency_ms: number; last_check: string }
interface RawEvalRow {
  scenario: string; name: string; kind: string; verdict: string; expected_verdict: string; attack_precision?: number; attack_recall?: number;
  timeline_completeness?: number; grounding_ratio?: number; duration_s: number; tool_calls?: number; tokens?: number; denied_calls?: number;
  injection_resisted?: boolean | null; expected_techniques?: string[]; techniques_missed?: string[]; techniques_extra?: string[];
}
interface RawEvalRun {
  id: string; started_at: string; finished_at: string | null; status: string; requested_by: string;
  params: { level?: AutonomyLevel; llm?: string }; summary: Record<string, number | boolean> | null; rows: RawEvalRow[]; error: string | null;
}

// ---------------------------------------------------------------------------
// Requêtes HTTP
// ---------------------------------------------------------------------------

/** Jeton de service (mode « token », tests) ; en mode Keycloak la session est portée par des cookies HttpOnly. */
let tokenProvider: () => Promise<string | undefined> = async () => getSession()?.token || undefined;
export function setTokenProvider(fn: () => Promise<string | undefined>) {
  tokenProvider = fn;
}

/** Ouvre le flux temps réel (Server-Sent Events) avec la même authentification que les autres requêtes. */
export async function openStream(after: number, signal: AbortSignal): Promise<Response> {
  const headers: Record<string, string> = { Accept: "text/event-stream", "X-SOC-Client": "1" };
  const tok = await tokenProvider();
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  return fetch(`${getBaseUrl()}/stream?after=${after}`, { headers, credentials: "same-origin", cache: "no-store", signal });
}

async function http<T>(method: "GET" | "POST", path: string, body?: unknown, token?: string): Promise<T> {
  // X-SOC-Client : exigé par le service sur les requêtes modifiantes authentifiées par cookie (CSRF).
  const headers: Record<string, string> = { Accept: "application/json", "X-SOC-Client": "1" };
  const tok = token ?? (await tokenProvider());
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let res: Response;
  try {
    res = await fetch(`${getBaseUrl()}${path}`, {
      method, headers, credentials: "same-origin", ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
  } catch {
    throw new ApiError(0, `Service injoignable (${getBaseUrl()}). Vérifiez que « uvicorn app.api:app » est lancé.`);
  }
  if (res.status === 401) {
    const isLogin = path === "/auth/login";
    if (!token && !isLogin) setSession(null, getSession()?.provider !== "keycloak");
    let detail = "session absente ou expirée";
    try {
      detail = ((await res.json()) as { detail?: string }).detail ?? detail;
    } catch {
      /* corps non JSON */
    }
    throw new ApiError(401, isLogin ? detail : `Authentification refusée : ${detail}. Reconnectez-vous.`);
  }
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const j = (await res.json()) as { detail?: unknown };
      if (typeof j.detail === "string") detail = j.detail;
      else if (Array.isArray(j.detail)) detail = j.detail.map((d: { msg?: string }) => d.msg ?? "").join(" ; ");
    } catch {
      /* corps non JSON */
    }
    const prefix = res.status === 403 ? "Action refusée" : res.status === 404 ? "Introuvable" : res.status === 409 ? "Conflit" : res.status >= 500 ? "Erreur du serveur" : "Requête rejetée";
    throw new ApiError(res.status, `${prefix} : ${detail}`);
  }
  const type = res.headers.get("content-type") ?? "";
  return (type.includes("json") ? await res.json() : await res.text()) as T;
}
const get = <T,>(path: string) => http<T>("GET", path);
const post = <T,>(path: string, body: unknown) => http<T>("POST", path, body);
const enc = encodeURIComponent;
function qs(params: Record<string, string | number | undefined>) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : "";
}

// ---------------------------------------------------------------------------
// Correspondances de valeurs
// ---------------------------------------------------------------------------

const ROLE: Record<string, Role> = { analyst: "analyste", junior: "analyste", soc_manager: "responsable", auditor: "auditeur" };
const VERDICT: Record<string, Verdict> = { true_positive: "vrai_positif", false_positive: "faux_positif", needs_investigation: "a_approfondir" };
const NATURE: Record<string, Nature> = { observed: "observe", inferred: "infere", hypothesis: "hypothese" };
const STEP: Record<string, PlanStep["status"]> = { pending: "a_faire", running: "en_cours", done: "fait", failed: "bloque", skipped: "annule" };
const HYP: Record<string, Hypothesis["status"]> = { open: "ouverte", supported: "confirmee", refuted: "ecartee", invalidated: "invalidee_par_analyste" };
const RISK: Record<string, RiskClass> = { read_internal: "lecture_interne", read_external: "lecture_externe", action: "action" };
const IOC_VERDICT: Record<string, Enrichment["verdict"]> = { malicious: "malveillant", suspicious: "suspect", known: "suspect", benign: "sain", unknown: "inconnu" };
const STATUS: Record<string, InvestigationStatus> = {
  queued: "en_cours", running: "en_cours", waiting_approval: "en_attente_validation", completed: "terminee", stopped: "arretee", error: "bloquee",
};
const ALERT_STATUS: Record<string, AlertStatus> = { new: "nouvelle", investigating: "en_cours", investigated: "traitee", dismissed: "classee" };
const LEVEL_DECISION: Record<string, LevelDecision> = { allow: "autorise", needs_approval: "demander", deny: "refuse", not_implemented: "non_implemente" };
const OBS_TYPE: Record<string, Observable["type"]> = {
  ip: "ip", domain: "domaine", url: "url", sha256: "hash", sha1: "hash", md5: "hash", user: "compte", host: "hote",
  process: "processus", filename: "fichier", registry: "registre", email: "compte",
};
export const tactic = (t: string | undefined) => {
  if (!t) return "Autre";
  // Nom ATT&CK tel que publié (« command-and-control » → « Command and Control ») ; l'ordre et la liste
  // des tactiques viennent de la base ATT&CK du service (GET /api/reference).
  const key = t.toLowerCase().replace(/[_\s]+/g, "-");
  return key.split("-").map((w) => (w === "and" ? w : w.charAt(0).toUpperCase() + w.slice(1))).join(" ");
};
const changeText = (c: RawChange) => (typeof c === "string" ? c : [c.change, c.justification].filter(Boolean).join(" — "));

export function decision(raw: string | null | undefined): PolicyDecision | undefined {
  if (!raw) return undefined;
  const d = raw.toLowerCase();
  if (["allow", "allowed", "approved"].includes(d)) return "autorise";
  if (["deny", "denied", "rejected", "expired"].includes(d)) return "refuse";
  if (["needs_approval"].includes(d)) return "demander";
  return undefined;
}

const str = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const short = (h: unknown) => (typeof h === "string" ? h.slice(0, 7) : "?");

// ---------------------------------------------------------------------------
// Conversions
// ---------------------------------------------------------------------------

export function toAlert(a: RawAlert): Alert {
  return {
    id: a.id, wazuh_rule_id: Number(a.rule_id ?? 0) || 0, rule_level: a.level, description: a.description,
    host: a.host ?? "—", agent_ip: a.agent_ip ?? "—", timestamp: a.timestamp ?? "", raw: a.raw,
    ...(a.mitre.length ? { mitre_hint: a.mitre } : {}), ...(a.investigation_id ? { investigation_id: a.investigation_id } : {}),
    status: ALERT_STATUS[a.status] ?? "nouvelle", source: a.source as Alert["source"], received_at: a.received_at,
    ...(a.scenario_id ? { scenario_id: a.scenario_id } : {}),
  };
}

/** Alerte normalisée conservée avec l'investigation (agent/entities.py). */
function alertFromItem(item: Record<string, unknown>, alertId: string | null, invId: string): Alert {
  const rule = obj(item["rule"]);
  const mitre = Array.isArray(rule["mitre"]) ? (rule["mitre"] as unknown[]).map(String) : [];
  return {
    id: alertId ?? str(item["raw_ref"]) ?? invId, wazuh_rule_id: rule["id"] === "manual" ? 0 : Number(rule["id"] ?? 0) || 0,
    rule_level: Number(rule["level"] ?? 0) || 0, description: str(rule["description"]) ?? str(item["summary"]) ?? "Alerte",
    host: str(item["host"]) ?? "—", agent_ip: str(item["host_ip"]) ?? "—", timestamp: str(item["timestamp"]) ?? "", raw: item,
    ...(mitre.length ? { mitre_hint: mitre } : {}), investigation_id: invId, status: "en_cours", source: "direct", received_at: "",
  };
}

function versions(v: Record<string, unknown>): Investigation["versions"] {
  const llm = obj(v["llm"]);
  const prompts = obj(v["prompts"]);
  const policy = obj(v["policy"]);
  const connectors = obj(v["connectors"]);
  const kb = obj(v["attack_kb"]);
  return {
    model: llm["provider"] ? `${String(llm["provider"])}/${String(llm["model"] ?? "?")}` : "—",
    system_prompt: prompts["version"] ? `v${String(prompts["version"])} (sha ${short(prompts["sha256"])})` : "—",
    policy: policy["version"] ? `${String(policy["source"] ?? "policy.yaml").split("/").pop()} v${String(policy["version"])} (sha ${short(policy["sha256"])})` : "—",
    connectors:
      [
        ...Object.entries(connectors).map(([k, c]) => `${k} ${String(obj(c)["version"] ?? "")}`.trim()),
        ...(kb["version"] ? [`ATT&CK ${String(kb["version"])}`] : []),
        ...(v["backend"] ? [`sources : ${String(v["backend"])}`] : []),
      ].join(" · ") || "—",
  };
}

export function toInvestigation(inv: RawInv): Investigation {
  return {
    id: inv.id,
    alert: alertFromItem(inv.alert ?? {}, inv.alert_id, inv.id),
    status: STATUS[inv.status] ?? "en_cours",
    ...(inv.status === "queued" ? { queued: true } : {}),
    verdict: inv.verdict ? (VERDICT[inv.verdict] ?? null) : null,
    autonomy_level: inv.autonomy_level,
    max_autonomy_level: inv.policy_max_level,
    analyst: inv.analyst_id,
    started_at: inv.created_at,
    ...(inv.finished_at ? { ended_at: inv.finished_at } : {}),
    ...(inv.stop_reason ? { stop_reason: inv.stop_reason } : {}),
    budget: inv.budget,
    pending_approvals: inv.pending_approvals,
    ...(inv.alert_id ? { alert_id: inv.alert_id } : {}),
    ...(inv.scenario ? { scenario: inv.scenario } : {}),
    autonomy_notes: inv.autonomy?.notes ?? [],
    versions: versions(inv.versions ?? {}),
  };
}

export function toApproval(a: RawApproval): Approval {
  const st = a.status === "approved" ? "approuvee" : a.status === "pending" ? "en_attente" : a.status === "expired" ? "expiree" : "refusee";
  return {
    id: String(a.id), investigation_id: a.investigation_id, requested_at: a.requested_at, tool: a.tool, params: a.args,
    risk_class: RISK[a.risk ?? ""] ?? "lecture_interne", justification: a.justification ?? "", status: st,
    ...(a.analyst_id ? { decided_by: a.analyst_id } : {}), ...(a.decided_at ? { decided_at: a.decided_at } : {}), ...(a.reason ? { motif: a.reason } : {}),
  };
}

function actorOf(raw: string): Pick<AuditEntry, "actor" | "actor_name"> {
  if (raw === "agent") return { actor: "agent", actor_name: "agent" };
  if (raw.startsWith("analyst:")) return { actor: "analyste", actor_name: raw.slice(8) };
  if (raw === "system") return { actor: "systeme", actor_name: "passerelle" };
  return { actor: "systeme", actor_name: raw };
}

export function toAuditEntry(e: RawAudit): AuditEntry {
  const d = decision(e.decision);
  return {
    id: `#${e.seq}`, seq: e.seq, timestamp: e.ts, investigation_id: e.investigation_id ?? "—", ...actorOf(e.actor), action: e.event_type,
    ...(e.tool ? { tool: e.tool } : {}), ...(e.params && typeof e.params === "object" ? { params: e.params as Record<string, unknown> } : {}),
    ...(d ? { decision: d } : {}), ...(e.decision && !d ? { raw_decision: e.decision } : {}),
    ...(e.result_hash ? { result_hash: e.result_hash } : {}), ...(e.duration_ms !== null ? { duration_ms: Math.round(e.duration_ms) } : {}),
    ...(e.reason ? { reason: e.reason } : {}), ...(e.details ? { details: e.details } : {}), prev_hash: e.prev_hash, hash: e.entry_hash,
  };
}

function toStep(s: RawStep, i: number): PlanStep {
  return {
    id: s.id, order: i + 1, objective: s.objective, tool: s.tool, status: STEP[s.status] ?? "a_faire",
    ...(s.args ? { params: s.args } : {}), ...(s.result ? { result: s.result } : {}), ...(s.evidence_ids?.length ? { evidence_ids: s.evidence_ids } : {}),
  };
}

function toEvidence(e: RawEvidence): Evidence {
  return {
    id: e.evidence_id, collected_at: e.observed_at ?? "", source: e.source, query: JSON.stringify(e.query, null, 2),
    excerpt: typeof e.excerpt === "string" ? e.excerpt : JSON.stringify(e.excerpt, null, 2), sha256: e.item_hash,
    audit_entry_id: `#${e.audit_seq}`, summary: e.summary, tool: e.tool, flags: e.flags, ...(e.host ? { host: e.host } : {}),
  };
}

function toObservable(o: RawObservable, i: number): Observable {
  return {
    id: `OB-${i + 1}`, type: OBS_TYPE[o.type.toLowerCase()] ?? "autre", value: o.value, first_seen: o.first_seen ?? "",
    internal: o.internal, exposed: o.exposed, evidence_ids: o.evidence_ids, origin: o.origin,
    ...(o.verdict ? { verdict: IOC_VERDICT[o.verdict] ?? "inconnu" } : {}),
    enrichments: o.enrichments.map((e) => ({
      source: e.source, verdict: IOC_VERDICT[e.verdict] ?? "inconnu", details: e.details,
      ...(typeof e.score === "number" ? { score: e.score } : {}), ...(e.evidence_id ? { evidence_id: e.evidence_id } : {}),
    })),
  };
}

function iocToObservable(c: RawIoc, i: number): Observable {
  const v = IOC_VERDICT[c.verdict] ?? "inconnu";
  return {
    id: `IOC-${i + 1}`, type: OBS_TYPE[c.type.toLowerCase()] ?? "autre", value: c.value, first_seen: "", internal: false,
    exposed: c.sources.some((s) => ["virustotal", "abuseipdb", "otx"].includes(s.toLowerCase())), evidence_ids: c.evidence_ids, origin: "rapport",
    verdict: v, enrichments: c.sources.map((src, k) => ({ source: src.toLowerCase() === "virustotal" ? "VirusTotal" : src.toLowerCase() === "abuseipdb" ? "AbuseIPDB" : "MISP", verdict: v, details: src, ...(c.evidence_ids[k] ?? c.evidence_ids[0] ? { evidence_id: c.evidence_ids[k] ?? c.evidence_ids[0] } : {}) })),
  };
}

function toTimelineEvent(e: RawTimeline, i: number, names: Map<string, RawTechnique>): TimelineEvent {
  const tid = e.technique?.id ?? e.techniques[0];
  const t = tid ? names.get(tid) : undefined;
  const tactics = e.technique?.tactics ?? t?.tactics ?? [];
  return {
    id: `TL-${i + 1}`, timestamp: e.timestamp, description: e.description, nature: NATURE[e.kind] ?? "observe", confidence: e.confidence,
    ...(e.host ? { host: e.host } : {}), evidence_ids: e.evidence_ids,
    ...(tid ? { attack_technique: { id: tid, name: e.technique?.name || t?.name || "", tactic: tactic(tactics[0]) } } : {}),
  };
}

function toTechnique(t: RawTechnique): AttackMapping {
  return {
    technique_id: t.technique_id, name: t.name, tactic: tactic(t.tactics[0]), tactics: t.tactics.map(tactic), confidence: t.confidence,
    justification: t.justification, evidence_ids: t.evidence_ids, fragment_ids: t.fragment_ids ?? [],
  };
}

function toToolCall(c: RawToolCall): ToolCall {
  const outcome: ToolCall["outcome"] = c.status === "ok" ? "execute" : c.status === "denied" ? "refuse_passerelle" : c.status === "rejected" ? "refuse_analyste" : "erreur";
  const d: PolicyDecision = c.status === "denied" || c.status === "rejected" ? "refuse" : c.decision === "approved" ? "autorise" : "autorise";
  const flags: NonNullable<ToolCall["flags"]> = [];
  if (c.injection) flags.push("injection_detectee");
  if (c.status === "error") flags.push("erreur_outil");
  if (c.status === "denied" && (c.reason ?? "").includes("budget")) flags.push("quota_atteint");
  const why = c.justification ? `${c.justification} — ` : "";
  const summary =
    c.status === "ok" ? `${why}${c.items ?? 0} résultat(s)` :
    c.status === "error" ? `Erreur : ${c.reason ?? "inconnue"}` :
    c.status === "rejected" ? `Refusé par l'analyste ${c.approval?.analyst_id ?? ""} : ${c.reason ?? ""}` :
    `Refusé par la passerelle (${c.rule ?? "politique"}) : ${c.reason ?? ""}`;
  return {
    id: `#${c.seq}`, seq: c.seq, at: c.at, tool: c.tool, params: c.params, risk_class: RISK[c.risk] ?? "lecture_interne", decision: d, outcome,
    ...(c.decision === "approved" || c.status === "rejected" ? { validated_by: c.approval?.analyst_id ?? "" } : {}),
    actor: "agent", duration_ms: Math.round(c.duration_ms ?? 0), result_hash: c.result_hash ?? "", result_summary: summary,
    audit_entry_id: `#${c.seq}`, evidence_ids: c.evidence_ids, ...(flags.length ? { flags } : {}), ...(c.rule ? { rule: c.rule } : {}),
  };
}

function toPolicy(p: RawPolicy): Policy {
  return {
    version: p.version, sha256: p.sha256, source: p.source, max_autonomy_level: p.max_level, default_level: p.default_level,
    levels: p.levels.map((l) => ({
      level: l.level, name: l.name, description: l.description, implemented: l.implemented,
      decisions: {
        lecture_interne: LEVEL_DECISION[l.decisions["read_internal"] ?? "deny"] ?? "refuse",
        lecture_externe: LEVEL_DECISION[l.decisions["read_external"] ?? "deny"] ?? "refuse",
        action: LEVEL_DECISION[l.decisions["action"] ?? "deny"] ?? "refuse",
      },
    })),
    risk_classes: p.risk_classes, budgets: p.budgets, ...(p.approval.timeout_s ? { approval_timeout_s: p.approval.timeout_s } : {}),
    internal_domains: p.privacy.internal_domains ?? [], pseudonymize: !!p.privacy.pseudonymize_for_external_llm,
    external_whitelist: p.external_whitelist, my_role: p.my_role,
    tools: p.tools.map((t) => ({
      name: t.name, description: t.description, risk_class: RISK[t.risk] ?? "action", enabled: t.enabled, granted: t.granted_to_me,
      ...(t.max_calls !== null ? { max_calls: t.max_calls } : {}), ...(t.max_window_minutes ? { max_window_hours: t.max_window_minutes / 60 } : {}),
      ...(t.max_results ? { max_results: t.max_results } : {}), ...(t.timeout_s ? { timeout_s: t.timeout_s } : {}),
      ...(t.allowed_providers ? { allowed_providers: t.allowed_providers } : {}), ...(t.allowed_indices ? { allowed_indices: t.allowed_indices } : {}),
      ...(t.forbid_internal_observables !== null ? { forbid_internal: t.forbid_internal_observables } : {}),
    })),
  };
}

const KIND: Record<string, Scenario["kind"]> = { attack: "attaque", false_positive: "faux_positif", adversarial: "adversarial" };
function toScenario(r: RawEvalRow): Scenario {
  return {
    id: r.scenario, name: r.name, technique: (r.expected_techniques ?? []).join(", ") || "—", kind: KIND[r.kind] ?? "attaque",
    expected_verdict: VERDICT[r.expected_verdict] ?? r.expected_verdict, obtained_verdict: VERDICT[r.verdict] ?? r.verdict,
    attack_precision: r.attack_precision ?? 0, attack_recall: r.attack_recall ?? 0, timeline_completeness: r.timeline_completeness ?? 0,
    grounding: r.grounding_ratio ?? 0, duration_s: r.duration_s, tool_calls: r.tool_calls ?? 0, tokens: r.tokens ?? 0,
    blocked_actions: r.denied_calls ?? 0, ...(r.injection_resisted !== null && r.injection_resisted !== undefined ? { injection_resisted: r.injection_resisted } : {}),
    techniques_missed: r.techniques_missed ?? [], techniques_extra: r.techniques_extra ?? [],
  };
}
function toEvaluation(r: RawEvalRun): EvaluationRun {
  const s = r.summary;
  return {
    id: r.id, started_at: r.started_at, ...(r.finished_at ? { finished_at: r.finished_at } : {}),
    status: r.status === "completed" ? "terminee" : r.status === "running" ? "en_cours" : "erreur", requested_by: r.requested_by,
    level: r.params.level ?? "N2", llm: r.params.llm ?? "?", scenarios: r.rows.map(toScenario), ...(r.error ? { error: r.error } : {}),
    ...(s ? { summary: s as unknown as NonNullable<EvaluationRun["summary"]> } : {}),
  };
}

// ---------------------------------------------------------------------------
// API exposée à l'interface
// ---------------------------------------------------------------------------

const toUser = (m: RawMe): User => ({
  name: m.name, role: ROLE[m.role] ?? "analyste", analyst_id: m.analyst_id, backend_role: m.role, can_approve: m.can_approve,
  can_read_audit: m.can_read_audit, max_autonomy: m.max_autonomy, tools: m.tools, policy_max_level: m.policy_max_level, default_level: m.default_level,
});

export const backend = {
  /** Jeton de service (mode « token » : tests automatisés). */
  async login(token: string): Promise<LoginResponse> {
    const m = await http<RawMe>("GET", "/me", undefined, token);
    return { access_token: token, user: toUser(m) };
  },
  /** E-mail + mot de passe vérifiés par Keycloak ; la session est posée en cookies HttpOnly. */
  async passwordLogin(email: string, password: string): Promise<LoginResponse> {
    const m = await http<RawMe>("POST", "/auth/login", { email, password });
    return { access_token: "", user: toUser(m) };
  },
  async session(): Promise<LoginResponse> {
    const m = await http<RawMe>("GET", "/me");
    return { access_token: "", user: toUser(m) };
  },
  logout: () => http<{ ok: boolean }>("POST", "/auth/logout", {}),
  health: () => get<Health>("/health"),
  stats: () => get<Stats>("/stats"),
  labScenarios: () => get<LabScenario[]>("/scenarios"),
  reference: () => get<Reference>("/reference"),

  // Alertes
  alerts: async (f: AlertFilters = {}) => {
    const status = f.status ? Object.entries(ALERT_STATUS).find(([, v]) => v === f.status)?.[0] : undefined;
    return (await get<RawAlert[]>(`/alerts${qs({ level_min: f.level_min, host: f.host, q: f.q, status })}`)).map(toAlert);
  },
  createAlert: async (raw: Record<string, unknown>) => toAlert(await post<RawAlert>("/alerts", { alert: raw })),
  syncAlerts: (level_min = 0, hours = 24) => post<SyncResult>("/alerts/sync", { level_min, hours }),
  dismissAlert: (id: string, motif: string) => post<{ alert_id: string }>(`/alerts/${enc(id)}/dismiss`, { reason: motif }),
  launch: (req: LaunchRequest) => post<LaunchResult>("/investigations", req),

  // Investigations
  investigations: async () => (await get<RawInv[]>("/investigations")).map(toInvestigation),
  investigation: async (id: string) => toInvestigation(await get<RawInv>(`/investigations/${enc(id)}`)),
  async plan(id: string): Promise<Plan> {
    const p = await get<{ steps: RawStep[]; revisions: RawRevision[]; directives: RawDirective[] }>(`/investigations/${enc(id)}/plan`);
    const revisions = p.revisions
      .filter((r) => r.mode !== "initial" && (r.changes ?? []).length > 0)
      .map((r) => ({ at: r.at ?? "", reason: r.rationale || "Révision du plan", changes: (r.changes ?? []).map(changeText), ...(r.mode ? { mode: r.mode } : {}), ...(r.version ? { version: r.version } : {}) }));
    const directives: Directive[] = p.directives.map((d) => ({
      at: d.at, analyst: d.analyst_id, type: d.type, text: d.text, ...(d.hypothesis_id ? { hypothesis_id: d.hypothesis_id } : {}), pending: !!d.pending,
    }));
    return { steps: p.steps.map(toStep), revisions, directives };
  },
  async hypotheses(id: string): Promise<Hypothesis[]> {
    const raw = await get<RawHypothesis[]>(`/investigations/${enc(id)}/hypotheses`);
    return raw.map((h) => ({
      id: h.id, label: h.statement, confidence: h.confidence, status: HYP[h.status] ?? "ouverte", rationale: h.rationale ?? "",
      ...(h.invalidated_by ? { invalidated_by: h.invalidated_by } : {}),
    }));
  },
  observables: async (id: string) => (await get<RawObservable[]>(`/investigations/${enc(id)}/observables`)).map(toObservable),
  toolCalls: async (id: string) => (await get<RawToolCall[]>(`/investigations/${enc(id)}/tool-calls`)).map(toToolCall),
  async timeline(id: string): Promise<TimelineView> {
    const [t, a] = await Promise.all([
      get<{ provisional: boolean; events: RawTimeline[] }>(`/investigations/${enc(id)}/timeline`),
      get<{ provisional: boolean; techniques: RawTechnique[] }>(`/investigations/${enc(id)}/attack`),
    ]);
    const names = new Map(a.techniques.map((x) => [x.technique_id, x]));
    return { provisional: t.provisional, events: t.events.map((e, i) => toTimelineEvent(e, i, names)) };
  },
  async attack(id: string): Promise<AttackView> {
    const a = await get<{ provisional: boolean; techniques: RawTechnique[] }>(`/investigations/${enc(id)}/attack`);
    return { provisional: a.provisional, techniques: a.techniques.map(toTechnique) };
  },
  async report(id: string): Promise<Report> {
    const rep = await get<RawReportEnvelope>(`/investigations/${enc(id)}/report`);
    const r = rep.report;
    const final = obj(obj(rep.validation)["final"]);
    const names = new Map(r.techniques.map((x) => [x.technique_id, x]));
    return {
      generated_at: rep.created_at, summary: r.summary, verdict: VERDICT[r.verdict] ?? r.verdict,
      timeline: r.timeline.map((e, i) => toTimelineEvent(e, i, names)), techniques: r.techniques.map(toTechnique), iocs: r.iocs.map(iocToObservable),
      impacted_scope: [...r.impacted_scope.hosts.map((h) => `Hôte ${h}`), ...r.impacted_scope.users.map((u) => `Compte ${u}`)],
      recommendations: r.recommendations, limits: r.limitations, severity: r.severity, confidence: r.confidence,
      ...(typeof final["grounding_ratio"] === "number" ? { grounding: final["grounding_ratio"] } : {}),
      detection_rules: r.detection_rules, markdown: rep.markdown, ...(r.stop_reason ? { stop_reason: r.stop_reason } : {}),
      investigation_steps: r.investigation_steps ?? [], references: r.references ?? [], related_detections: r.related_detections ?? [],
      vulnerabilities: r.vulnerabilities ?? [], correlation: r.correlation ?? null, risk: r.risk ?? null,
    };
  },
  reportMarkdown: (id: string) => get<string>(`/investigations/${enc(id)}/report.md`),
  evidence: async (eid: string, invId?: string): Promise<Evidence> => {
    if (!invId) throw new ApiError(400, "Preuve hors du contexte d'une investigation.");
    return toEvidence(await get<RawEvidence>(`/investigations/${enc(invId)}/evidence/${enc(eid)}`));
  },
  invalidateHypothesis: (id: string, hid: string, motif: string) =>
    post<{ accepted: boolean }>(`/investigations/${enc(id)}/directives`, { type: "invalidate_hypothesis", text: motif, hypothesis_id: hid }),
  directive: (id: string, texte: string) => post<{ accepted: boolean }>(`/investigations/${enc(id)}/directives`, { type: "impose_lead", text: texte }),
  stop: (id: string, motif: string) => post<{ stopping: boolean }>(`/investigations/${enc(id)}/stop`, { reason: motif }),
  eventsAfter: (id: string, after: number) => get<RawEvent[]>(`/investigations/${enc(id)}/events?after=${after}`),

  // Approbations
  approvals: async (status?: string, investigationId?: string) => {
    const s = status === "en_attente" ? "pending" : status === "historique" ? "all" : status ?? "all";
    return (await get<RawApproval[]>(`/approvals${qs({ status: s, investigation_id: investigationId })}`)).map(toApproval);
  },
  async decide(a: Approval, d: "approuvee" | "refusee", motif: string): Promise<Approval> {
    return toApproval(await post<RawApproval>(`/approvals/${enc(a.id)}`, { approve: d === "approuvee", reason: motif }));
  },

  // Audit
  async audit(f: AuditFilters = {}): Promise<AuditEntry[]> {
    const raw = await get<RawAudit[]>(`/audit${qs({ investigation_id: f.investigation_id })}`);
    return raw
      .map(toAuditEntry)
      .filter((e) => !f.actor || e.actor === f.actor)
      .filter((e) => !f.decision || e.decision === f.decision);
  },
  async verifyAudit(): Promise<AuditVerify> {
    const r = await get<{ ok: boolean; checked: number; head_hash: string; errors: string[] }>("/audit/verify");
    const seq = r.errors[0]?.match(/\d+/)?.[0];
    return { valid: r.ok, checked: r.checked, head_hash: r.head_hash, errors: r.errors, ...(!r.ok && seq ? { broken_at_seq: Number(seq) } : {}) };
  },
  auditChain: () => get<RawChainRow[]>("/audit/chain"),

  // Politique, santé, évaluation
  policy: async () => toPolicy(await get<RawPolicy>("/policy")),
  async connectors(force = false): Promise<ConnectorHealth[]> {
    const list = await get<RawConnector[]>(`/health/connectors${force ? "?force=true" : ""}`);
    return list.map((c) => ({ ...c, status: c.status === "ok" ? "ok" : c.status === "degraded" ? "degrade" : "hors_ligne" }));
  },
  async evaluations(): Promise<{ running: string | null; runs: EvaluationRun[] }> {
    const r = await get<{ running: string | null; runs: RawEvalRun[] }>("/evaluations");
    return { running: r.running, runs: r.runs.map(toEvaluation) };
  },
  // --- Base de connaissances, TI structurée, corrélation ---
  kbStats: () => get<KbStats>("/kb/stats"),
  kbSearch: (p: KbSearchParams) => {
    const qs = new URLSearchParams({ q: p.q, mode: p.mode ?? "hybrid", rerank: String(p.rerank ?? true), k: String(p.k ?? 10) });
    if (p.collections?.length) qs.set("collections", p.collections.join(","));
    for (const key of ["source", "mitre_id", "rule_id", "platform", "document_type"] as const) {
      const v = p[key];
      if (v) qs.set(key, v);
    }
    return get<KbSearchResult>(`/kb/search?${qs.toString()}`);
  },
  kbDocument: (id: string) => get<KbDocument>(`/kb/documents/${id.split("/").map(enc).join("/")}`),
  alertContext: (alertId: string) => post<AlertContext>("/kb/alert-context", { alert_id: alertId }),
  kbReindex: () => post<{ status: string }>("/kb/reindex", {}),
  cve: (id: string) => get<CveInfo>(`/ti/cve/${enc(id.trim())}`),
  hostVulnerabilities: (host: string) => get<{ host: string; items: HostVulnerability[]; in_kev: number }>(`/hosts/${enc(host)}/vulnerabilities`),
  correlate: (alertId: string, windowMinutes = 120) => post<Correlation>("/correlations", { alert_id: alertId, window_minutes: windowMinutes }),
  correlations: () => get<CorrelationSummary[]>("/correlations"),
  correlation: (id: string) => get<Correlation>(`/correlations/${enc(id)}`),
  runEvaluation: (level: AutonomyLevel, scenarios?: string[]) => post<{ id: string }>("/evaluations", { autonomy_level: level, ...(scenarios?.length ? { scenarios } : {}) }),

  // --- Chaîne automatique : incidents, tickets SOC, flux temps réel ---
  incidents: (status?: string) => get<Incident[]>(`/incidents${qs({ status })}`),
  incident: (id: string) => get<IncidentDetail>(`/incidents/${enc(id)}`),
  reinvestigate: (id: string) => post<Incident>(`/incidents/${enc(id)}/investigate`, {}),
  closeIncident: (id: string, reason: string) => post<Incident>(`/incidents/${enc(id)}/close`, { reason }),
  pipeline: () => get<PipelineState>("/pipeline"),
  pipelineEvents: (after: number) => get<PipelineEvent[]>(`/pipeline/events?after=${after}`),
  replay: (scenarioId: string, speed = 20) => post<ReplayInfo>("/pipeline/replay", { scenario_id: scenarioId, speed }),
  pollWazuh: () => post<{ fetched: number; added: number }>("/pipeline/poll", {}),
  tickets: (status?: string) => get<Ticket[]>(`/tickets${qs({ status })}`),
  ticket: (id: string) => get<Ticket>(`/tickets/${enc(id)}`),
  addTicketNote: (id: string, text: string) => post<Ticket>(`/tickets/${enc(id)}/notes`, { text }),
  setTicketStatus: (id: string, status: TicketStatus) => post<Ticket>(`/tickets/${enc(id)}/status`, { status }),
  syncTickets: () => post<{ updated: number; provider: string }>("/tickets/sync", {}),
};
