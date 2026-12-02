import type { InvestigationStatus, Nature, PolicyDecision, RiskClass, Role, Verdict } from "@/types/api";

export const ROLE_LABEL: Record<Role, string> = {
  analyste: "Analyste SOC", responsable: "Responsable SOC", auditeur: "Auditeur", administrateur: "Administrateur",
};
export const STATUS_LABEL: Record<InvestigationStatus, string> = {
  en_cours: "En cours", en_attente_validation: "En attente de validation", terminee: "Terminée", arretee: "Arrêtée", bloquee: "Bloquée",
};
export const VERDICT_LABEL: Record<Verdict, string> = {
  vrai_positif: "Vrai positif", faux_positif: "Faux positif", a_approfondir: "À approfondir",
};
export const DECISION_LABEL: Record<PolicyDecision, string> = { autorise: "Autorisé", refuse: "Refusé", demander: "Demandé" };
export const RISK_LABEL: Record<RiskClass, string> = { lecture_interne: "Lecture interne", lecture_externe: "Lecture externe", action: "Action" };
export const NATURE_LABEL: Record<Nature, string> = { observe: "Observé", infere: "Inféré", hypothese: "Hypothèse" };

export function fmtDateTime(iso: string | undefined) {
  if (!iso) return "—";
  return new Date(iso).toLocaleString("fr-FR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
export function fmtTime(iso: string) {
  return new Date(iso).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
export function fmtDuration(s: number) {
  const m = Math.floor(s / 60);
  const r = Math.round(s % 60);
  return m ? `${m} min ${String(r).padStart(2, "0")} s` : `${r} s`;
}
export function fmtAge(iso: string) {
  const d = Math.max(0, Date.now() - Date.parse(iso)) / 1000;
  if (d < 60) return `${Math.round(d)} s`;
  if (d < 3600) return `${Math.round(d / 60)} min`;
  if (d < 86400) return `${Math.round(d / 3600)} h`;
  return `${Math.round(d / 86400)} j`;
}
export const pct = (n: number) => `${Math.round(n * 100)} %`;
/** Identifiant court pour les tableaux denses (INV-20261125-163320-a55bf7 → INV-…a55bf7). */
export const shortId = (id: string) => (id.length > 14 ? `${id.slice(0, 4)}…${id.slice(-6)}` : id);
/** Identifiant d'approbation : #11 pour les identifiants numériques de l'API. */
export const approvalLabel = (id: string) => (/^\d+$/.test(id) ? `#${id}` : id);
