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
export interface ReportReference { doc_id: string; title: string; source: string; url?: string | null; role: string; evidence_id: string; license?: string | null }
export interface ReportDetection { doc_id: string; title: string; source: string; url?: string | null; evidence_id: string; mitre_ids: string[]; false_positives?: unknown }
export interface ReportVulnerability { cve: string; package?: string | null; version?: string | null; score?: number | null; severity?: string | null; in_kev: boolean; priority?: string | null; evidence_ids: string[] }
export interface ReportRisk { score: number; level: string; factors: string[] }
export interface Report {
  generated_at: string; summary: string; verdict: string; timeline: TimelineEvent[]; techniques: AttackMapping[];
  iocs: Observable[]; impacted_scope: string[]; recommendations: string[]; limits: string[];
  severity?: string; confidence?: number; grounding?: number; detection_rules?: string[]; markdown?: string; stop_reason?: string;
  investigation_steps: string[]; references: ReportReference[]; related_detections: ReportDetection[];
  vulnerabilities: ReportVulnerability[]; correlation?: CorrelationInReport | null; risk?: ReportRisk | null;
}

// --- Base de connaissances (RAG hybride Qdrant), TI structurée, corrélation ---
export type KbCollection = "wazuh_rules" | "mitre_attack" | "sigma_rules" | "incident_response" | "detection_guides";
export interface KbHit {
  doc_id: string; collection: string; source: string; document_type: string; title: string; rule_id?: string | null;
  mitre_ids: string[]; tactics: string[]; severity?: string | null; level?: number | null; platforms: string[];
  source_url?: string | null; license?: string | null; version?: string | null; snippet: string;
  score: number; rrf: number; dense_rank?: number | null; sparse_rank?: number | null; rerank?: number | null;
}
export interface KbSearchParams {
  q: string; collections?: string[]; source?: string; mitre_id?: string; rule_id?: string; platform?: string;
  document_type?: string; mode?: "hybrid" | "dense" | "sparse"; rerank?: boolean; k?: number;
}
export interface KbSearchResult { query: string; hits: KbHit[]; trace: Record<string, unknown> }
export interface KbCollectionStats { description: string; indexed: number; documents: number; sources: Record<string, number>; document_types: Record<string, number> }
export interface KbSource {
  label: string; documents: number; version?: string | null; commit?: string | null; date?: string | null; url?: string | null;
  license?: string | null; collections: Record<string, number>; document_types: Record<string, number>;
}
export interface KbStats {
  status: string; error?: string | null; progress: Record<string, { done: number; total: number }>; messages: string[];
  backend: string; encoder?: string | null; dim?: number | null; reranker?: string | null; built_at?: string | null;
  fingerprint?: string | null; index_fingerprint?: string | null; collections: Record<string, KbCollectionStats>;
  sources: Record<string, KbSource>; corpus_generated_at?: string | null; collections_order: string[];
  ti: { kev: { count: number; ransomware_known: number; catalog_version: string | null; latest_added: string | null };
        nvd: { count: number; from_api: number; online: boolean }; notice: string; abusech_configured: boolean };
}
export interface KbDocument {
  doc_id: string; collection: string; source: string; document_type: string; title: string; text: string; content?: string;
  content_format?: string; rule_id?: string; mitre_ids?: string[]; tactics?: string[]; severity?: string; level?: number;
  platforms?: string[]; tags?: string[]; version?: string; source_url?: string; updated_at?: string; license?: string;
  extra?: Record<string, unknown>;
}
export interface KbEvidenceHit extends KbHit { content?: string; content_format?: string; investigation_steps?: string; phase?: string; playbook?: string }
export interface AlertContext {
  alert: { id?: string; rule_id: string; description?: string; level?: number; agent?: string; platform?: string | null };
  query: string;
  rule: null | {
    doc_id: string; rule_id: string; title: string; level: number; mitre_ids: string[]; source_url?: string; content?: string;
    groups: string[]; frequency?: number | null; timeframe?: number | null; same: string[];
    conditions: { type: string; name?: string; value: string; negate?: boolean }[]; compliance: string[]; version?: string;
    parents: { doc_id: string; rule_id: string; title: string; level: number }[]; children: { doc_id: string; rule_id: string; title: string; level: number }[];
    decoder: null | { doc_id: string; title: string; fields: string[] };
  };
  techniques: { doc_id: string; id: string; name: string; title: string; tactics: string[]; origin: string; detection: string[]; data_components: string[]; mitigations: string[]; groups: string[]; source_url?: string }[];
  detections: Record<string, KbEvidenceHit[]>; procedures: KbEvidenceHit[]; guidance: KbEvidenceHit[]; related_techniques: KbEvidenceHit[];
  trace: Record<string, unknown>[]; references: { doc_id: string; title: string; source: string; url?: string; role: string }[];
  elapsed_ms: number; index: { encoder?: string | null; reranker?: string | null };
}
export interface CveInfo {
  cve: string; in_kev: boolean; priority: string; priority_reason: string; summary: string; sources: string[];
  kev: null | { vendor: string; product: string; name: string; date_added: string; due_date: string; ransomware: string; required_action: string; description: string; cwes: string[] };
  nvd: null | { description: string; published: string; last_modified: string; cvss: { version?: string; score?: number; severity?: string; vector?: string }; cwe: string[]; references: string[]; source: string; url: string };
  errors: Record<string, string>;
}
export interface CorrelationCheck { check: string; label: string; status: "confirmed" | "partial" | "not_found" | "inconclusive"; detail: string; evidence?: string[] }
export interface CorrelationStep { name: string; label: string; count: number; first: string | null; last: string | null; rules: string[]; techniques: string[]; alert_refs?: string[] }
export interface CorrelationInReport {
  id: string; pattern: string | null; score: number; verified: boolean; entities: { hosts: string[]; source_ips: string[]; users: string[] };
  tactics: string[]; steps: CorrelationStep[]; verification: CorrelationCheck[]; conclusion: string; caveat: string; evidence_ids: string[];
}
export interface CorrelationAlert { raw_ref: string; timestamp: string; host: string; rule_id: string; level: number; description: string; mitre: string[]; summary: string; step: string | null }
export interface Correlation {
  id: string; window: { start: string; end: string; minutes: number }; entities: { hosts: string[]; source_ips: string[]; users: string[] };
  alerts: CorrelationAlert[]; candidates: number; patterns: { id: string; name: string; steps: CorrelationStep[]; completeness: number }[];
  best_pattern: string | null; verification: CorrelationCheck[]; verified: boolean; score: number; severity: string; tactics: string[];
  conclusion: string; caveat: string; alert_id?: string | null; created_at?: string; analyst_id?: string;
}
export interface CorrelationSummary {
  id: string; created_at: string; analyst_id: string; alert_id: string | null; pattern: string | null; score: number; verified: boolean;
  alerts: number; severity?: string; entities?: Correlation["entities"]; conclusion?: string;
}
export interface HostVulnerability {
  cve: string; package: string; version: string; severity: string; score: number | null; in_kev: boolean; kev_due_date?: string | null;
  ransomware?: string | null; priority: string; priority_reason: string; description?: string; timestamp?: string | null;
}
export interface ConnectorHealth { name: string; role: string; detail: string; status: "ok" | "degrade" | "hors_ligne"; latency_ms: number; last_check: string }
export interface Health { status: string; backend: string; llm: string; llm_configured?: string; llm_model: string; llm_label?: string; ticketing?: string;
  pipeline?: { enabled: boolean; window_min: number; min_level: number; autonomy: AutonomyLevel; sources: string[] }; knowledge_sources?: string[]; policy_version: string; attack_kb: string; database: string; auth: "token" | "keycloak" | "mixed" }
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
export interface LabScenario { id: string; name: string; description: string; kind: string; expected_verdict: string; techniques: string[]; replay_alerts: number }
export interface Reference {
  attack: { version: string; tactics: { id: string; name: string }[] };
  autonomy_levels: { level: AutonomyLevel; name: string; implemented: boolean }[];
  ticket_statuses: { id: TicketStatus; label: string }[];
  kb_collections: { id: string; label: string; description: string }[];
  objectives: { max_duration_s: number };
  ticketing: string;
}
export interface LaunchRequest { autonomy_level: AutonomyLevel; alert_id?: string; scenario_id?: string; alert?: Record<string, unknown> }
export interface SyncResult { fetched: number; added: number; invalid: number }


// ---------------------------------------------------------------------------
// Chaîne automatique : incidents corrélés, tickets SOC, flux temps réel
// ---------------------------------------------------------------------------
export type IncidentStatus = "collecting" | "investigating" | "investigated" | "error" | "closed";
export type TicketStatus = "new" | "assigned" | "planned" | "waiting" | "solved" | "closed";
export interface TicketRef {
  id: string; provider: "internal" | "glpi"; external_id: string | null; url: string | null; status: TicketStatus;
  status_label: string; priority: number; sync_state: "synced" | "pending" | "error" | "local"; sync_error: string | null;
  title: string; created_at: string; updated_at: string;
}
export interface TicketFollowup { at: string; author: string; content: string; synced: boolean }
export interface Ticket extends TicketRef {
  incident_id: string; content?: string; followups: TicketFollowup[];
  incident?: Pick<Incident, "id" | "title" | "status" | "verdict" | "severity" | "risk_score" | "alert_count" | "max_level" | "entities">;
}
export interface IncidentHistory { investigation_id: string; started_at: string; finished_at?: string; status?: string; verdict?: string | null; alerts: number; seed_alert: string }
export interface Incident {
  id: string; created_at: string; updated_at: string; status: IncidentStatus; status_label: string; title: string;
  batch: string | null; max_level: number; alert_count: number; first_seen: string | null; last_seen: string | null;
  entities: { hosts?: string[]; ips?: string[]; users?: string[] }; rules: string[]; mitre: string[];
  investigation_id: string | null; history: IncidentHistory[]; verdict: string | null; severity: string | null;
  confidence: number | null; risk_score: number | null; summary: string | null; pattern: string | null;
  pending_update: number; closed_by: string | null; ticket: TicketRef | null;
  run: { status: string; steps?: number; tool_calls?: number } | null;
}
export interface IncidentAlert {
  id: string; timestamp: string | null; rule_id: string | null; level: number; description: string; host: string | null;
  agent_ip: string | null; mitre: string[]; source: string; status: string;
}
export interface IncidentDetail extends Incident {
  alerts: IncidentAlert[];
  report: {
    verdict?: string; severity?: string; confidence?: number; summary?: string; recommendations?: string[];
    investigation_steps?: string[]; limitations?: string[];
    risk?: { score: number; level: string; factors: string[] } | null;
    techniques?: { technique_id: string; name: string; tactics: string[]; confidence: number; justification?: string }[];
    timeline?: { timestamp: string; host?: string | null; description: string; kind: string; confidence: number; techniques: string[] }[];
    iocs?: { type: string; value: string; verdict: string; sources: string[] }[];
    impacted_scope?: { hosts: string[]; users: string[] };
    correlation?: { conclusion?: string; caveat?: string; best_pattern?: string | null; score?: number } | null;
  } | null;
  ticket_full: Ticket | null;
}
export interface PipelineEvent {
  seq: number; at: string; type: string; incident_id?: string; alert_id?: string; investigation_id?: string; ticket_id?: string;
  level?: number; host?: string | null; rule_id?: string | null; description?: string; title?: string; verdict?: string | null;
  risk?: number | null; alert_count?: number; reopened?: boolean; provider?: string; url?: string | null; sync_state?: string;
  status?: string; error?: string; scenario?: string; total?: number; sent?: number; source?: string; alerts?: number;
  external_id?: string | null;
}
export interface ReplayInfo { batch: string; scenario: string; total: number; sent: number; status: string; started_at: string; by: string }
export interface PipelineState {
  config: {
    enabled: boolean; min_level: number; window_min: number; quiet_s: number; max_hold_s: number; urgent_level: number;
    max_parallel: number; autonomy: string; ticketing: "internal" | "glpi"; backend: string; llm: string;
    poll: { enabled: boolean; last_run: string | null; last_error: string | null; fetched: number; added?: number };
    replays: ReplayInfo[];
  };
  incidents: { total: number; open: number; by_status: Record<string, number>; by_verdict: Record<string, number> };
  last_seq: number;
  tickets: { provider: string; total: number };
}
