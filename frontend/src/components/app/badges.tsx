import type { ReactNode } from "react";
import { AlertTriangle, Ban, CheckCircle2, CircleDashed, Clock, Hand, Loader2, ShieldCheck, ShieldX, XCircle } from "lucide-react";
import type {
  AutonomyLevel, ConnectorHealth, Enrichment, Hypothesis, InvestigationStatus, Nature, PlanStep, PolicyDecision, RiskClass, Verdict,
} from "@/types/api";
import { DECISION_LABEL, NATURE_LABEL, RISK_LABEL, STATUS_LABEL, VERDICT_LABEL } from "@/lib/labels";
import { cn } from "@/lib/utils";

export type Tone = "attaque" | "collecte" | "ti" | "agent" | "controle" | "neutral";

const TONE: Record<Tone, string> = {
  attaque: "bg-attaque/15 text-attaque-fg border-attaque/40",
  collecte: "bg-collecte/15 text-collecte-fg border-collecte/40",
  ti: "bg-ti/15 text-ti-fg border-ti/40",
  agent: "bg-agent/15 text-agent-fg border-agent/40",
  controle: "bg-controle/15 text-controle-fg border-controle/40",
  neutral: "bg-muted text-muted-foreground border-border",
};

export function Pill({ tone = "neutral", className, children, title }: { tone?: Tone; className?: string; children: ReactNode; title?: string }) {
  return (
    <span
      title={title}
      className={cn("inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none", TONE[tone], className)}
    >
      {children}
    </span>
  );
}

/** Niveau Wazuh : 0–6 neutre, 7–9 orange, 10–12 rouge, 13–15 rouge vif. */
export function LevelBadge({ level }: { level: number }) {
  const cls =
    level >= 13
      ? "bg-attaque text-white border-attaque"
      : level >= 10
        ? "bg-attaque/20 text-attaque-fg border-attaque/50"
        : level >= 7
          ? "bg-collecte/20 text-collecte-fg border-collecte/50"
          : "bg-muted text-muted-foreground border-border";
  return (
    <span title={`Niveau Wazuh ${level} sur 15`} className={cn("tabular inline-flex h-5 min-w-7 items-center justify-center rounded border px-1 font-mono text-[11px] font-semibold", cls)}>
      {level}
    </span>
  );
}

export function DecisionBadge({ decision }: { decision: PolicyDecision }) {
  const map: Record<PolicyDecision, { tone: Tone; icon: ReactNode }> = {
    autorise: { tone: "controle", icon: <ShieldCheck className="size-3" /> },
    refuse: { tone: "attaque", icon: <ShieldX className="size-3" /> },
    demander: { tone: "collecte", icon: <Hand className="size-3" /> },
  };
  const m = map[decision];
  return (
    <Pill tone={m.tone} title="Décision de la passerelle d'outils">
      {m.icon}
      {DECISION_LABEL[decision]}
    </Pill>
  );
}

export function RiskBadge({ risk }: { risk: RiskClass }) {
  const tone: Record<RiskClass, Tone> = { lecture_interne: "neutral", lecture_externe: "ti", action: "attaque" };
  return <Pill tone={tone[risk]}>{RISK_LABEL[risk]}</Pill>;
}

/** Observé = plein, Inféré = contour, Hypothèse = contour pointillé. */
export function NatureBadge({ nature }: { nature: Nature }) {
  const cls: Record<Nature, string> = {
    observe: "bg-agent text-white border-agent",
    infere: "bg-transparent text-agent-fg border-agent",
    hypothese: "bg-transparent text-muted-foreground border-muted-foreground border-dashed",
  };
  return <span className={cn("inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none", cls[nature])}>{NATURE_LABEL[nature]}</span>;
}

export function StatusBadge({ status }: { status: InvestigationStatus }) {
  const map: Record<InvestigationStatus, { tone: Tone; icon: ReactNode }> = {
    en_cours: { tone: "agent", icon: <Loader2 className="size-3 animate-spin" /> },
    en_attente_validation: { tone: "collecte", icon: <Hand className="size-3" /> },
    terminee: { tone: "controle", icon: <CheckCircle2 className="size-3" /> },
    arretee: { tone: "neutral", icon: <Ban className="size-3" /> },
    bloquee: { tone: "attaque", icon: <AlertTriangle className="size-3" /> },
  };
  const m = map[status];
  return (
    <Pill tone={m.tone}>
      {m.icon}
      {STATUS_LABEL[status]}
    </Pill>
  );
}

export function VerdictBadge({ verdict }: { verdict: Verdict | null | string }) {
  if (!verdict || !(verdict in VERDICT_LABEL)) return <Pill>Sans verdict</Pill>;
  const v = verdict as Verdict;
  const tone: Record<Verdict, Tone> = { vrai_positif: "attaque", faux_positif: "controle", a_approfondir: "collecte" };
  return <Pill tone={tone[v]}>{VERDICT_LABEL[v]}</Pill>;
}

export function AutonomyBadge({ level }: { level: AutonomyLevel }) {
  return (
    <Pill tone="agent" className="font-mono" title="Niveau d'autonomie de l'agent">
      {level}
    </Pill>
  );
}

export function StepStatusIcon({ status }: { status: PlanStep["status"] }) {
  switch (status) {
    case "fait":
      return <CheckCircle2 className="size-4 text-controle-fg" aria-label="Fait" />;
    case "en_cours":
      return <Loader2 className="size-4 animate-spin text-agent-fg" aria-label="En cours" />;
    case "bloque":
      return <AlertTriangle className="size-4 text-attaque-fg" aria-label="Bloqué" />;
    case "annule":
      return <XCircle className="size-4 text-muted-foreground" aria-label="Annulé" />;
    default:
      return <CircleDashed className="size-4 text-muted-foreground" aria-label="À faire" />;
  }
}

export const HYP_STATUS_LABEL: Record<Hypothesis["status"], string> = {
  ouverte: "Ouverte",
  confirmee: "Confirmée",
  ecartee: "Écartée",
  invalidee_par_analyste: "Invalidée par l'analyste",
};

export function HypStatusBadge({ status }: { status: Hypothesis["status"] }) {
  const tone: Record<Hypothesis["status"], Tone> = { ouverte: "agent", confirmee: "controle", ecartee: "neutral", invalidee_par_analyste: "attaque" };
  return <Pill tone={tone[status]}>{HYP_STATUS_LABEL[status]}</Pill>;
}

export function EnrichVerdict({ e }: { e: Enrichment }) {
  const tone: Record<Enrichment["verdict"], Tone> = { malveillant: "attaque", suspect: "collecte", inconnu: "neutral", sain: "controle" };
  return (
    <Pill tone={tone[e.verdict]} title={e.details}>
      {e.verdict}
      {e.score !== undefined ? <span className="tabular opacity-80">· {e.score}</span> : null}
    </Pill>
  );
}

export function ConnectorDot({ status, className }: { status: ConnectorHealth["status"]; className?: string }) {
  const cls = status === "ok" ? "bg-controle" : status === "degrade" ? "bg-collecte" : "bg-attaque";
  const label = status === "ok" ? "opérationnel" : status === "degrade" ? "dégradé" : "hors ligne";
  return <span role="img" aria-label={label} title={label} className={cn("inline-block size-2 rounded-full", cls, className)} />;
}

/** Catégorie visuelle d'un outil, alignée sur les couleurs des schémas du projet. */
export function toolTone(tool: string): Tone {
  if (tool === "search_logs" || tool === "get_alert_context" || tool === "get_process_tree" || tool === "correlate_alerts" || tool === "host_vulnerabilities") return "collecte";
  if (tool === "attack_search" || tool === "knowledge_search" || tool === "wazuh_rule_lookup") return "agent";
  if (tool === "isolate_host") return "attaque";
  return "ti";
}

export function ToolName({ tool }: { tool: string }) {
  return (
    <Pill tone={toolTone(tool)} className="font-mono">
      {tool}
    </Pill>
  );
}

export function AgeTag({ children }: { children: ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
      <Clock className="size-3" />
      {children}
    </span>
  );
}
