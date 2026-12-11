import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "@tanstack/react-router";
import { BellRing, Bot, Flame, Link2, Radio, Ticket as TicketIcon, Layers, CircleAlert, Play, CheckCircle2 } from "lucide-react";
import { api } from "@/lib/api";
import { useMode } from "@/lib/queries";
import { fmtAge } from "@/lib/labels";
import { onLive, onLiveReconnect } from "@/lib/live";
import { cn } from "@/lib/utils";
import type { IncidentStatus, PipelineEvent, TicketRef } from "@/types/api";
import { Pill, type Tone } from "@/components/app/badges";

// ------------------------------------------------------------------ libellés
export const INCIDENT_STATUS: Record<IncidentStatus, { label: string; tone: Tone }> = {
  collecting: { label: "Regroupement", tone: "collecte" },
  investigating: { label: "Investigation IA", tone: "agent" },
  investigated: { label: "Investigué", tone: "controle" },
  error: { label: "Erreur", tone: "attaque" },
  closed: { label: "Clos", tone: "neutral" },
};
export const VERDICT: Record<string, { label: string; tone: Tone }> = {
  true_positive: { label: "Vrai positif", tone: "attaque" },
  false_positive: { label: "Faux positif", tone: "controle" },
  needs_investigation: { label: "À approfondir", tone: "collecte" },
};
export const SEVERITY: Record<string, { label: string; tone: Tone; color: string }> = {
  critical: { label: "Critique", tone: "attaque", color: "var(--color-attaque)" },
  high: { label: "Élevée", tone: "attaque", color: "oklch(0.72 0.18 40)" },
  medium: { label: "Moyenne", tone: "collecte", color: "var(--color-collecte)" },
  low: { label: "Faible", tone: "controle", color: "var(--color-controle)" },
};
export const TICKET_STATUS: Record<string, Tone> = {
  new: "collecte", assigned: "agent", planned: "agent", waiting: "ti", solved: "controle", closed: "neutral",
};
export const PRIORITY: Record<number, string> = { 1: "Très basse", 2: "Basse", 3: "Moyenne", 4: "Haute", 5: "Très haute", 6: "Majeure" };

export function IncidentStatusPill({ status }: { status: IncidentStatus }) {
  const s = INCIDENT_STATUS[status] ?? { label: status, tone: "neutral" as Tone };
  return (
    <Pill tone={s.tone} className="gap-1.5">
      {status === "collecting" || status === "investigating" ? <span className="live-dot size-1.5 rounded-full bg-current" /> : null}
      {s.label}
    </Pill>
  );
}
export function VerdictPill({ verdict }: { verdict: string | null | undefined }) {
  if (!verdict) return <Pill>Sans verdict</Pill>;
  const v = VERDICT[verdict] ?? { label: verdict, tone: "neutral" as Tone };
  return <Pill tone={v.tone}>{v.label}</Pill>;
}
export function SeverityPill({ severity }: { severity: string | null | undefined }) {
  if (!severity) return null;
  const s = SEVERITY[severity] ?? { label: severity, tone: "neutral" as Tone };
  return <Pill tone={s.tone}>{s.label}</Pill>;
}
export function TicketPill({ ticket, compact }: { ticket: TicketRef | null; compact?: boolean }) {
  if (!ticket) return <span className="text-xs text-muted-foreground">—</span>;
  const label = ticket.provider === "glpi" && ticket.external_id ? `GLPI #${ticket.external_id}` : ticket.id;
  return (
    <span className="inline-flex items-center gap-1.5">
      <Pill tone={TICKET_STATUS[ticket.status] ?? "neutral"} className="font-mono">
        <TicketIcon className="size-3" /> {label}
      </Pill>
      {!compact ? <span className="text-[11px] text-muted-foreground">{ticket.status_label}</span> : null}
      {ticket.sync_state === "error" ? (
        <span title={ticket.sync_error ?? ""} className="text-attaque-fg">
          <CircleAlert className="size-3.5" />
        </span>
      ) : null}
    </span>
  );
}

/** Jauge circulaire du risque (0–100). */
export function RiskRing({ score, size = 72, label = "risque" }: { score: number | null | undefined; size?: number; label?: string }) {
  const v = Math.max(0, Math.min(100, score ?? 0));
  const r = size / 2 - 6;
  const c = 2 * Math.PI * r;
  const color = v >= 80 ? "var(--color-attaque)" : v >= 60 ? "oklch(0.72 0.18 40)" : v >= 35 ? "var(--color-collecte)" : "var(--color-controle)";
  return (
    <div className="relative grid shrink-0 place-items-center" style={{ width: size, height: size }} aria-label={`Risque ${score ?? "inconnu"} sur 100`}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--color-border)" strokeWidth="5" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth="5"
          strokeLinecap="round"
          strokeDasharray={`${(c * v) / 100} ${c}`}
          style={{ filter: `drop-shadow(0 0 6px ${color})`, transition: "stroke-dasharray .8s ease" }}
        />
      </svg>
      <div className="absolute text-center leading-none">
        <div className="font-display tabular text-lg font-semibold">{score ?? "—"}</div>
        {size >= 64 ? <div className="mt-0.5 text-[9px] uppercase tracking-wider text-muted-foreground">{label}</div> : null}
      </div>
    </div>
  );
}

/** Barre de niveau Wazuh compacte (0–15). */
export function LevelMeter({ level }: { level: number }) {
  const color = level >= 12 ? "bg-attaque" : level >= 7 ? "bg-collecte" : "bg-controle";
  return (
    <span className="inline-flex items-center gap-1.5" title={`Niveau Wazuh ${level}`}>
      <span className="flex h-3 items-end gap-[2px]">
        {[3, 6, 9, 12, 15].map((t, i) => (
          <span key={t} className={cn("w-[3px] rounded-sm", level >= t - 2 ? color : "bg-border")} style={{ height: `${5 + i * 2}px` }} />
        ))}
      </span>
      <span className="tabular font-mono text-xs">{level}</span>
    </span>
  );
}

// ---------------------------------------------------------- chaîne animée
export interface FlowStage {
  key: string;
  label: string;
  value: ReactNode;
  hint: string;
  icon: ReactNode;
  tone: string;
  active?: boolean;
}

/** Les quatre étapes de la chaîne, reliées par un flux animé. */
export function PipelineFlow({ stages }: { stages: FlowStage[] }) {
  return (
    <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
      {stages.map((s, i) => (
        <div key={s.key} className="relative">
          <div className={cn("glass glass-edge h-full p-4 transition", s.active && "ring-1 ring-primary/50")}>
            <div className="flex items-center justify-between">
              <div className={cn("grid size-9 place-items-center rounded-lg", s.tone)}>{s.icon}</div>
              <span className="font-display text-[11px] font-semibold text-muted-foreground">0{i + 1}</span>
            </div>
            <div className="font-display tabular mt-3 text-3xl font-semibold">{s.value}</div>
            <div className="mt-0.5 text-sm font-medium">{s.label}</div>
            <div className="text-xs text-muted-foreground">{s.hint}</div>
            {s.active ? (
              <div className="absolute right-3 top-3 flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-primary">
                <span className="live-dot size-1.5 rounded-full bg-primary text-primary" /> actif
              </div>
            ) : null}
          </div>
          {i < stages.length - 1 ? (
            <svg className="absolute -right-3 top-1/2 z-10 hidden h-4 w-6 -translate-y-1/2 md:block" viewBox="0 0 24 16" aria-hidden>
              <path d="M0 8 H20" stroke="var(--color-primary)" strokeWidth="2" className="flow-line" />
              <path d="M16 3 L22 8 L16 13" fill="none" stroke="var(--color-primary)" strokeWidth="2" />
            </svg>
          ) : null}
        </div>
      ))}
    </div>
  );
}

// ---------------------------------------------------------- flux temps réel
const EVENT_META: Record<string, { icon: ReactNode; tone: string; text: (e: PipelineEvent) => ReactNode }> = {
  alert: {
    icon: <BellRing className="size-3.5" />, tone: "text-collecte-fg bg-collecte/15",
    text: (e) => (
      <>
        Alerte <span className="font-mono">{e.rule_id ?? "?"}</span> niv. {e.level} sur <b>{e.host ?? "?"}</b> — {e.description}
      </>
    ),
  },
  incident_opened: {
    icon: <Flame className="size-3.5" />, tone: "text-attaque-fg bg-attaque/15",
    text: (e) => (
      <>
        Nouvel incident <IncLink id={e.incident_id} /> : {e.title}
      </>
    ),
  },
  alert_correlated: {
    icon: <Link2 className="size-3.5" />, tone: "text-ti-fg bg-ti/15",
    text: (e) => (
      <>
        Alerte rattachée à <IncLink id={e.incident_id} /> ({e.alert_count} alertes){e.reopened ? " — incident rouvert" : ""}
      </>
    ),
  },
  investigation_started: {
    icon: <Bot className="size-3.5" />, tone: "text-agent-fg bg-agent/15",
    text: (e) => (
      <>
        L'agent IA enquête sur <IncLink id={e.incident_id} /> ({e.alerts} alertes)
      </>
    ),
  },
  investigation_finished: {
    icon: <CheckCircle2 className="size-3.5" />, tone: "text-controle-fg bg-controle/15",
    text: (e) => (
      <>
        Investigation de <IncLink id={e.incident_id} /> terminée : {VERDICT[e.verdict ?? ""]?.label ?? e.status}
        {e.risk != null ? ` · risque ${e.risk}/100` : ""}
      </>
    ),
  },
  ticket: {
    icon: <TicketIcon className="size-3.5" />, tone: "text-primary bg-primary/15",
    text: (e) => (
      <>
        Ticket {e.provider === "glpi" && e.external_id ? `GLPI #${e.external_id}` : e.ticket_id} pour <IncLink id={e.incident_id} />
        {e.sync_state === "error" ? " (GLPI injoignable, nouvelle tentative)" : ""}
      </>
    ),
  },
  replay_started: { icon: <Play className="size-3.5" />, tone: "text-muted-foreground bg-muted", text: (e) => <>Rejeu du scénario {e.scenario} ({e.total} alertes)</> },
  replay_done: { icon: <Radio className="size-3.5" />, tone: "text-muted-foreground bg-muted", text: (e) => <>Rejeu {e.scenario} terminé</> },
  incident_closed: { icon: <Layers className="size-3.5" />, tone: "text-muted-foreground bg-muted", text: (e) => <>Incident <IncLink id={e.incident_id} /> clos</> },
};

function IncLink({ id }: { id?: string }) {
  if (!id) return null;
  return (
    <Link to="/incidents/$id" params={{ id }} className="font-mono text-primary hover:underline">
      {id}
    </Link>
  );
}

/** Fil des événements de la chaîne : historique lu une fois, puis événements poussés par le flux temps réel. */
export function usePipelineFeed(max = 80) {
  const { mode, enabled } = useMode();
  const [events, setEvents] = useState<PipelineEvent[]>([]);
  const after = useRef(0);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    after.current = 0;
    setEvents([]);
    const add = (fresh: PipelineEvent[]) => {
      const news = fresh.filter((e) => e.seq > after.current);
      if (!news.length) return;
      after.current = news[news.length - 1]!.seq;
      setEvents((prev) => [...news.slice().reverse(), ...prev].slice(0, max));
    };
    const catchUp = () =>
      api.pipelineEvents(after.current).then((evs) => !cancelled && (setError(null), add(evs))).catch((e) => !cancelled && setError(e));
    void catchUp();
    const offLive = onLive((c) => {
      if (c.source === "pipeline" && c.event) {
        if (c.event.seq < after.current) { after.current = 0; setEvents([]); void catchUp(); return; } // service redémarré
        add([c.event]);
      }
    });
    const offRe = onLiveReconnect(() => void catchUp());
    return () => {
      cancelled = true;
      offLive();
      offRe();
    };
  }, [mode, enabled, max]);
  return { events, error };
}

export function EventFeed({ events, className }: { events: PipelineEvent[]; className?: string }) {
  if (!events.length) {
    return (
      <div className={cn("flex flex-col items-center justify-center gap-2 py-10 text-center text-sm text-muted-foreground", className)}>
        <Radio className="size-5" />
        En attente d'alertes Wazuh…
      </div>
    );
  }
  return (
    <ol className={cn("relative space-y-0.5", className)}>
      {events.map((e) => {
        const m = EVENT_META[e.type];
        if (!m) return null;
        return (
          <li key={e.seq} className="enter-up flex items-start gap-2.5 rounded-lg px-2 py-1.5 text-[13px] hover:bg-accent/40">
            <span className={cn("mt-0.5 grid size-6 shrink-0 place-items-center rounded-md", m.tone)}>{m.icon}</span>
            <span className="min-w-0 flex-1 leading-snug">{m.text(e)}</span>
            <span className="tabular shrink-0 text-[11px] text-muted-foreground">{fmtAge(e.at)}</span>
          </li>
        );
      })}
    </ol>
  );
}
