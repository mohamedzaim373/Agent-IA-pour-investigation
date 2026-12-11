import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import type { AlertFilters, Approval, AuditFilters, AutonomyLevel, LaunchRequest, TicketStatus } from "@/types/api";
import { api, errorMessage } from "./api";
import { liveFallback } from "./live";
import { useSettings } from "./settings";

/** Clés de cache, préfixées par l'adresse de l'API et l'analyste connecté. */
export const qk = {
  alerts: (s: string, f: AlertFilters) => [s, "alerts", f] as const,
  investigations: (s: string) => [s, "investigations"] as const,
  inv: (s: string, id: string, part: string) => [s, "inv", id, part] as const,
  invAll: (s: string, id: string) => [s, "inv", id] as const,
  evidence: (s: string, id: string) => [s, "evidence", id] as const,
  approvals: (s: string, status?: string) => [s, "approvals", status ?? "toutes"] as const,
  audit: (s: string, f: AuditFilters) => [s, "audit", f] as const,
  policy: (s: string) => [s, "policy"] as const,
  connectors: (s: string) => [s, "connectors"] as const,
  stats: (s: string) => [s, "stats"] as const,
  evaluations: (s: string) => [s, "evaluations"] as const,
  labScenarios: (s: string) => [s, "lab-scenarios"] as const,
  health: (s: string) => [s, "health"] as const,
  kbStats: (s: string) => [s, "kb-stats"] as const,
  kbSearch: (s: string, p: unknown) => [s, "kb-search", p] as const,
  kbDoc: (s: string, id: string) => [s, "kb-doc", id] as const,
  alertContext: (s: string, id: string) => [s, "alert-context", id] as const,
  correlations: (s: string) => [s, "correlations"] as const,
  correlation: (s: string, id: string) => [s, "correlation", id] as const,
  cve: (s: string, id: string) => [s, "cve", id] as const,
  hostVulns: (s: string, host: string) => [s, "host-vulns", host] as const,
  incidents: (s: string, status?: string) => [s, "incidents", status ?? "tous"] as const,
  incident: (s: string, id: string) => [s, "incident", id] as const,
  pipeline: (s: string) => [s, "pipeline"] as const,
  tickets: (s: string, status?: string) => [s, "tickets", status ?? "tous"] as const,
  reference: (s: string) => [s, "reference"] as const,
};

export function useMode() {
  const { baseUrl, session } = useSettings();
  return { mode: `${baseUrl}|${session?.user.analyst_id ?? ""}`, enabled: !!session };
}

/** Rafraîchit tout ce qui dépend d'une investigation (appelé à chaque événement temps réel). */
export function refreshInvestigation(qc: QueryClient, mode: string, id: string) {
  void qc.invalidateQueries({ queryKey: qk.invAll(mode, id) });
  void qc.invalidateQueries({ queryKey: qk.investigations(mode) });
  void qc.invalidateQueries({ queryKey: [mode, "approvals"] });
  void qc.invalidateQueries({ queryKey: [mode, "audit"] });
  void qc.invalidateQueries({ queryKey: [mode, "alerts"] });
  void qc.invalidateQueries({ queryKey: qk.stats(mode) });
}

/** Relecture de secours, seulement si le flux temps réel est coupé (lib/live.ts). */
const LIVE = liveFallback();

export const useAlerts = (f: AlertFilters = {}) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.alerts(mode, f), queryFn: () => api.alerts(f), enabled, refetchInterval: LIVE });
};
export const useInvestigations = () => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.investigations(mode), queryFn: () => api.investigations(), enabled, refetchInterval: LIVE });
};
export const useInvestigation = (id: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.inv(mode, id, "detail"), queryFn: () => api.investigation(id), enabled });
};
export const usePlan = (id: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.inv(mode, id, "plan"), queryFn: () => api.plan(id), enabled });
};
export const useHypotheses = (id: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.inv(mode, id, "hypotheses"), queryFn: () => api.hypotheses(id), enabled });
};
export const useObservables = (id: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.inv(mode, id, "observables"), queryFn: () => api.observables(id), enabled });
};
export const useToolCalls = (id: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.inv(mode, id, "tool-calls"), queryFn: () => api.toolCalls(id), enabled });
};
export const useTimeline = (id: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.inv(mode, id, "timeline"), queryFn: () => api.timeline(id), enabled });
};
export const useAttack = (id: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.inv(mode, id, "attack"), queryFn: () => api.attack(id), enabled });
};
export const useReport = (id: string, available: boolean) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.inv(mode, id, "report"), queryFn: () => api.report(id), enabled: enabled && available });
};
export const useEvidence = (eid: string | null, invId?: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: [...qk.evidence(mode, eid ?? ""), invId ?? ""], queryFn: () => api.evidence(eid ?? "", invId), enabled: enabled && !!eid });
};
export const useApprovals = (status?: string, investigationId?: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: [...qk.approvals(mode, status), investigationId ?? ""], queryFn: () => api.approvals(status, investigationId), enabled, refetchInterval: LIVE });
};
export const useAudit = (f: AuditFilters = {}) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.audit(mode, f), queryFn: () => api.audit(f), enabled });
};
export const usePolicy = () => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.policy(mode), queryFn: () => api.policy(), enabled, staleTime: 60_000 });
};
export const useConnectors = () => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.connectors(mode), queryFn: () => api.connectors(), enabled, refetchInterval: 60_000 });
};
export const useStats = () => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.stats(mode), queryFn: () => api.stats(), enabled, refetchInterval: LIVE });
};
export const useHealth = () => {
  const { mode } = useMode();
  return useQuery({ queryKey: qk.health(mode), queryFn: () => api.health(), staleTime: 30_000 });
};
export const useEvaluations = () => {
  const { mode, enabled } = useMode();
  return useQuery({
    queryKey: qk.evaluations(mode), queryFn: () => api.evaluations(), enabled,
    refetchInterval: LIVE,
  });
};
/** Données de référence du service : tactiques ATT&CK, niveaux d'autonomie, statuts de ticket, collections, objectifs. */
export const useReference = () => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.reference(mode), queryFn: () => api.reference(), enabled, staleTime: 5 * 60_000 });
};
export const useLabScenarios = () => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.labScenarios(mode), queryFn: () => api.labScenarios(), enabled, staleTime: 60_000 });
};

// --- Mutations -------------------------------------------------------------

export function useLaunch() {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: (req: LaunchRequest) => api.launch(req),
    onSuccess: (res) => {
      toast.success(`Investigation ${res.investigation_id} lancée (niveau ${res.autonomy_level}).`);
      for (const n of res.notes) toast.warning(n);
      void qc.invalidateQueries({ queryKey: [mode, "alerts"] });
      void qc.invalidateQueries({ queryKey: qk.investigations(mode) });
      void qc.invalidateQueries({ queryKey: qk.stats(mode) });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}

export function useCreateAlert() {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: (raw: Record<string, unknown>) => api.createAlert(raw),
    onSuccess: (a) => {
      toast.success(`Alerte ${a.id} ajoutée à la file.`);
      void qc.invalidateQueries({ queryKey: [mode, "alerts"] });
      void qc.invalidateQueries({ queryKey: qk.stats(mode) });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}

export function useSyncAlerts() {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: (v: { level_min: number; hours: number }) => api.syncAlerts(v.level_min, v.hours),
    onSuccess: (r) => {
      toast.success(`Synchronisation Wazuh : ${r.fetched} alerte(s) lue(s), ${r.added} nouvelle(s).`);
      void qc.invalidateQueries({ queryKey: [mode, "alerts"] });
      void qc.invalidateQueries({ queryKey: qk.stats(mode) });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}

export function useDismissAlert() {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: (v: { id: string; motif: string }) => api.dismissAlert(v.id, v.motif),
    onSuccess: (_r, v) => {
      toast.success(`Alerte ${v.id} classée sans suite. Décision journalisée.`);
      void qc.invalidateQueries({ queryKey: [mode, "alerts"] });
      void qc.invalidateQueries({ queryKey: qk.stats(mode) });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}

export function useDecide() {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: (v: { approval: Approval; decision: "approuvee" | "refusee"; motif: string }) => api.decide(v.approval, v.decision, v.motif),
    onSuccess: (a) => {
      toast.success(`Demande #${a.id} ${a.status === "approuvee" ? "approuvée" : "refusée"}. Décision journalisée.`);
      refreshInvestigation(qc, mode, a.investigation_id);
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}

export function useInvalidateHypothesis(invId: string) {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: (v: { hid: string; motif: string }) => api.invalidateHypothesis(invId, v.hid, v.motif),
    onSuccess: (_r, v) => {
      toast.success(`Hypothèse ${v.hid} invalidée : consigne transmise à l'agent.`);
      refreshInvestigation(qc, mode, invId);
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}

export function useDirective(invId: string) {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: (texte: string) => api.directive(invId, texte),
    onSuccess: () => {
      toast.success("Piste transmise à l'agent : prise en compte à la prochaine révision du plan.");
      refreshInvestigation(qc, mode, invId);
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}

export function useStop(invId: string) {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: (motif: string) => api.stop(invId, motif),
    onSuccess: () => {
      toast.success("Arrêt demandé : l'agent conclut avec les preuves déjà collectées.");
      refreshInvestigation(qc, mode, invId);
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}

export function useRunEvaluation() {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: (v: { level: AutonomyLevel; scenarios?: string[] }) => api.runEvaluation(v.level, v.scenarios),
    onSuccess: (r) => {
      toast.success(`Campagne ${r.id} lancée.`);
      void qc.invalidateQueries({ queryKey: qk.evaluations(mode) });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}

// --- Base de connaissances, TI structurée, corrélation ---
export const useKbStats = () => {
  const { mode, enabled } = useMode();
  return useQuery({
    queryKey: qk.kbStats(mode), queryFn: () => api.kbStats(), enabled,
    refetchInterval: LIVE,
  });
};
export const useKbSearch = (p: import("@/types/api").KbSearchParams | null) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.kbSearch(mode, p), queryFn: () => api.kbSearch(p!), enabled: enabled && !!p && p.q.trim().length >= 2 });
};
export const useKbDocument = (id: string | null) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.kbDoc(mode, id ?? ""), queryFn: () => api.kbDocument(id!), enabled: enabled && !!id });
};
export const useAlertContext = (alertId: string | null) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.alertContext(mode, alertId ?? ""), queryFn: () => api.alertContext(alertId!), enabled: enabled && !!alertId });
};
export const useCve = (id: string | null) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.cve(mode, id ?? ""), queryFn: () => api.cve(id!), enabled: enabled && !!id, retry: false });
};
export const useHostVulnerabilities = (host: string | null) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.hostVulns(mode, host ?? ""), queryFn: () => api.hostVulnerabilities(host!), enabled: enabled && !!host, retry: false });
};
export const useCorrelations = () => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.correlations(mode), queryFn: () => api.correlations(), enabled });
};
export const useCorrelation = (id: string | null) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.correlation(mode, id ?? ""), queryFn: () => api.correlation(id!), enabled: enabled && !!id });
};
export function useCorrelate() {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: ({ alertId, windowMinutes }: { alertId: string; windowMinutes: number }) => api.correlate(alertId, windowMinutes),
    onSuccess: (c) => {
      qc.setQueryData(qk.correlation(mode, c.id), c);
      void qc.invalidateQueries({ queryKey: qk.correlations(mode) });
      void qc.invalidateQueries({ queryKey: [mode, "audit"] });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}
export function useKbReindex() {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: () => api.kbReindex(),
    onSuccess: () => {
      toast.success("Reconstruction de l'index lancée");
      void qc.invalidateQueries({ queryKey: qk.kbStats(mode) });
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}


// ------------------------------------------------ chaîne automatique : incidents, tickets, flux
export const useIncidents = (status?: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.incidents(mode, status), queryFn: () => api.incidents(status), enabled, refetchInterval: LIVE });
};
export const useIncident = (id: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.incident(mode, id), queryFn: () => api.incident(id), enabled, refetchInterval: LIVE });
};
export const usePipeline = () => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.pipeline(mode), queryFn: () => api.pipeline(), enabled, refetchInterval: LIVE });
};
export const useTickets = (status?: string) => {
  const { mode, enabled } = useMode();
  return useQuery({ queryKey: qk.tickets(mode, status), queryFn: () => api.tickets(status), enabled, refetchInterval: LIVE });
};

function useSocMutation<A, R>(fn: (a: A) => Promise<R>, ok: (r: R, a: A) => string) {
  const qc = useQueryClient();
  const { mode } = useMode();
  return useMutation({
    mutationFn: fn,
    onSuccess: (r, a) => {
      toast.success(ok(r, a));
      for (const k of ["incidents", "incident", "pipeline", "tickets", "alerts", "investigations"]) {
        void qc.invalidateQueries({ queryKey: [mode, k] });
      }
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}
export const useReplay = () =>
  useSocMutation((a: { scenario: string; speed?: number }) => api.replay(a.scenario, a.speed),
    (r) => `Rejeu du scénario ${r.scenario} : ${r.total} alertes envoyées dans la chaîne comme par Wazuh.`);
export const usePollWazuh = () =>
  useSocMutation(() => api.pollWazuh(), (r) => `Wazuh lu : ${r.fetched} alerte(s), ${r.added} nouvelle(s).`);
export const useReinvestigate = () =>
  useSocMutation((id: string) => api.reinvestigate(id), (r) => `Nouvelle investigation de ${r.id} lancée.`);
export const useCloseIncident = () =>
  useSocMutation((a: { id: string; reason: string }) => api.closeIncident(a.id, a.reason), (r) => `Incident ${r.id} clos.`);
export const useTicketNote = () =>
  useSocMutation((a: { id: string; text: string }) => api.addTicketNote(a.id, a.text), (r) => `Note ajoutée au ticket ${r.id}.`);
export const useTicketStatus = () =>
  useSocMutation((a: { id: string; status: TicketStatus }) => api.setTicketStatus(a.id, a.status), (r) => `Ticket ${r.id} : ${r.status_label}.`);
export const useSyncTickets = () =>
  useSocMutation(() => api.syncTickets(), (r) => `Synchronisation ${r.provider} : ${r.updated} ticket(s) mis à jour.`);
