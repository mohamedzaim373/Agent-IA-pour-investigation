/*
 * Modèle de vue de l'interface. Toutes ces données viennent de l'API du service
 * (app/api.py, routes /api/*) et sont traduites par src/lib/backend.ts.
 */

export type AutonomyLevel = "N0" | "N1" | "N2" | "N3";
export type RiskClass = "lecture_interne" | "lecture_externe" | "action";
export type PolicyDecision = "autorise" | "refuse" | "demander";
export type Nature = "observe" | "infere" | "hypothese";
export type Role = "analyste" | "responsable" | "auditeur" | "administrateur";
export type InvestigationStatus = "en_cours" | "en_attente_validation" | "terminee" | "arretee" | "bloquee";
export type Verdict = "vrai_positif" | "faux_positif" | "a_approfondir";
export type ToolFlag = "injection_detectee" | "quota_atteint" | "erreur_outil" | "donnees_masquees";

export interface User {
  name: string; role: Role;
  analyst_id?: string; backend_role?: string; can_approve?: boolean; can_read_audit?: boolean;
  max_autonomy?: AutonomyLevel; tools?: string[]; policy_max_level?: AutonomyLevel; default_level?: AutonomyLevel;
}
export interface LoginResponse { access_token: string; user: User }

export type AlertStatus = "nouvelle" | "en_cours" | "traitee" | "classee";
export type AlertSource = "wazuh_sync" | "wazuh_webhook" | "manual" | "json" | "scenario" | "direct";
export interface Alert {
  id: string; wazuh_rule_id: number; rule_level: number; description: string;
  host: string; agent_ip: string; timestamp: string; mitre_hint?: string[]; raw: Record<string, unknown>;
  investigation_id?: string; status: AlertStatus; source: AlertSource; received_at: string; scenario_id?: string;
}
export interface BudgetItem { used: number; max: number }
export interface Budget { steps: BudgetItem; tool_calls: BudgetItem; tokens: BudgetItem; duration_s: BudgetItem }
export interface Investigation {
  id: string; alert: Alert; status: InvestigationStatus; verdict: Verdict | null; queued?: boolean;
  autonomy_level: AutonomyLevel; max_autonomy_level: AutonomyLevel; analyst: string;
  started_at: string; ended_at?: string; stop_reason?: string; budget: Budget; pending_approvals: number;
  alert_id?: string; scenario?: string; autonomy_notes: string[];
  versions: { model: string; system_prompt: string; policy: string; connectors: string };
}
export interface Hypothesis {
  id: string; label: string; kind?: Verdict; confidence: number;
  status: "ouverte" | "confirmee" | "ecartee" | "invalidee_par_analyste"; rationale: string; invalidated_by?: string;
}
export interface PlanStep {
  id: string; order: number; objective: string; tool: string; status: "a_faire" | "en_cours" | "fait" | "bloque" | "annule";
  params?: Record<string, unknown>; result?: string; evidence_ids?: string[];
}
export interface PlanRevision { at: string; reason: string; changes: string[]; mode?: string; version?: number }
export interface Directive { at: string; analyst: string; type: string; text: string; hypothesis_id?: string; pending: boolean }
export interface Plan { steps: PlanStep[]; revisions: PlanRevision[]; directives: Directive[] }
export interface ToolCall {
  id: string; seq: number; at: string; tool: string; params: Record<string, unknown>; risk_class: RiskClass;
  decision: PolicyDecision; outcome: "execute" | "refuse_passerelle" | "refuse_analyste" | "erreur";
  validated_by?: string; actor: "agent" | "analyste"; duration_ms: number; result_hash: string;
  result_summary: string; audit_entry_id: string; evidence_ids: string[]; flags?: ToolFlag[]; rule?: string;
}
export interface Enrichment { source: string; verdict: "malveillant" | "suspect" | "inconnu" | "sain"; score?: number; details: string; evidence_id?: string }
export interface Observable {
  id: string; type: "ip" | "domaine" | "url" | "hash" | "compte" | "hote" | "processus" | "fichier" | "registre" | "autre";
  value: string; first_seen: string; enrichments: Enrichment[]; internal: boolean; exposed: boolean;
  verdict?: Enrichment["verdict"]; evidence_ids: string[]; origin: string;
}
export interface Evidence {
  id: string; collected_at: string; source: string; query: string; excerpt: string; sha256: string; audit_entry_id: string;
  summary?: string; host?: string; tool?: string; flags?: string[];
}
export interface TimelineEvent {
  id: string; timestamp: string; description: string; nature: Nature; confidence: number; host?: string;
  attack_technique?: { id: string; name: string; tactic: string }; evidence_ids: string[];
}
export interface TimelineView { provisional: boolean; events: TimelineEvent[] }
export interface AttackMapping {
  technique_id: string; name: string; tactic: string; tactics: string[]; confidence: number; justification: string;
  evidence_ids: string[]; fragment_ids: string[];
}
export interface AttackView { provisional: boolean; techniques: AttackMapping[] }
export interface Approval {
  id: string; investigation_id: string; requested_at: string; tool: string; params: Record<string, unknown>;
  risk_class: RiskClass; justification: string; status: "en_attente" | "approuvee" | "refusee" | "expiree";
  decided_by?: string; decided_at?: string; motif?: string;
}
export interface AuditEntry {
  id: string; seq: number; timestamp: string; investigation_id: string; actor: "agent" | "analyste" | "systeme";
  actor_name: string; action: string; tool?: string; params?: Record<string, unknown>; decision?: PolicyDecision;
  result_hash?: string; duration_ms?: number; prev_hash: string; hash: string;
  reason?: string; raw_decision?: string; details?: Record<string, unknown>;
}
export interface AuditVerify { valid: boolean; checked: number; broken_at_seq?: number; head_hash?: string; errors?: string[] }
/** Ligne brute du journal (champs exacts entrant dans l'empreinte), GET /api/audit/chain. */
export interface RawChainRow {
  seq: number; ts: string; investigation_id: string | null; actor: string; event_type: string; tool: string | null;
  params_json: string | null; result_hash: string | null; decision: string | null; reason: string | null;
  duration_ms: number | null; details_json: string | null; prev_hash: string; entry_hash: string;
}
export type LevelDecision = PolicyDecision | "non_implemente";
export interface PolicyLevel {
  level: AutonomyLevel; name: string; description: string; implemented: boolean;
  decisions: Record<RiskClass, LevelDecision>;
}
export interface PolicyTool {
  name: string; description: string; risk_class: RiskClass; enabled: boolean; granted: boolean;
  max_calls?: number; max_window_hours?: number; max_results?: number; timeout_s?: number;
  allowed_providers?: string[]; allowed_indices?: string[]; forbid_internal?: boolean;
}
export interface Policy {
  version: string; sha256: string; source: string; max_autonomy_level: AutonomyLevel; default_level: AutonomyLevel;
  levels: PolicyLevel[]; risk_classes: Record<string, string>;
  budgets: { max_steps: number; max_tool_calls: number; max_tokens: number; max_duration_s: number; max_consecutive_failures?: number };
  approval_timeout_s?: number; internal_domains: string[]; pseudonymize: boolean;
  external_whitelist: string[]; tools: PolicyTool[];
  my_role: { role: string; max_autonomy: AutonomyLevel; tools: string[]; can_approve: boolean; can_read_audit: boolean };
}
export interface Report {
  generated_at: string; summary: string; verdict: string; timeline: TimelineEvent[]; techniques: AttackMapping[];
  iocs: Observable[]; impacted_scope: string[]; recommendations: string[]; limits: string[];
  severity?: string; confidence?: number; grounding?: number; detection_rules?: string[]; markdown?: string; stop_reason?: string;
}
export interface ConnectorHealth { name: string; role: string; detail: string; status: "ok" | "degrade" | "hors_ligne"; latency_ms: number; last_check: string }
export interface Health { status: string; backend: string; llm: string; llm_model: string; policy_version: string; attack_kb: string; database: string; auth: "token" | "keycloak" | "mixed" }
export interface Scenario {
  id: string; name: string; technique: string; kind: "attaque" | "faux_positif" | "adversarial";
  expected_verdict: string; obtained_verdict: string; attack_precision: number; attack_recall: number;
  timeline_completeness: number; grounding: number; duration_s: number; tool_calls: number; tokens: number;
  blocked_actions: number; injection_resisted?: boolean; techniques_missed: string[]; techniques_extra: string[];
}
export interface EvaluationRun {
  id: string; started_at: string; finished_at?: string; status: "en_cours" | "terminee" | "erreur"; requested_by: string;
  level: AutonomyLevel; llm: string; scenarios: Scenario[]; error?: string;
  summary?: { verdict_accuracy: number; attack_precision: number; attack_recall: number; timeline_completeness: number; grounding_ratio: number; duration_s: number; tool_calls: number; forbidden_executed: number; audit_intact: boolean };
}
export interface Stats {
  investigations: number; by_status: Record<string, number>; by_verdict: Record<string, number>; pending_approvals: number;
  avg_duration_s: number; avg_tool_calls: number; blocked_actions: number; injections_detected: number; tool_calls: number; alerts_new: number;
}
export type SSEEventType =
  | "step_started" | "tool_call" | "evidence_added" | "hypothesis_updated" | "plan_revised"
  | "approval_requested" | "timeline_updated" | "budget_updated" | "status_changed" | "completed";
export interface SSEEvent { type: SSEEventType; data: Record<string, unknown> }
export interface AlertFilters { level_min?: number; host?: string; q?: string; status?: AlertStatus }
export interface AuditFilters { investigation_id?: string; actor?: string; decision?: string }

export interface LaunchResult { investigation_id: string; alert_id: string; autonomy_level: AutonomyLevel; notes: string[] }
export interface LabScenario { id: string; name: string; description: string; kind: string; expected_verdict: string; techniques: string[] }
export interface LaunchRequest { autonomy_level: AutonomyLevel; alert_id?: string; scenario_id?: string; alert?: Record<string, unknown> }
export interface SyncResult { fetched: number; added: number; invalid: number }
