import { useMemo, useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import {
  ArrowLeft, Bot, CircleCheck, ExternalLink, Fingerprint, Globe, Lock, MessageSquarePlus, RefreshCw, Server, ShieldAlert, Target, User, Workflow,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCloseIncident, useIncident, usePipeline, useReinvestigate, useTicketNote, useTicketStatus } from "@/lib/queries";
import { canAct, useSettings } from "@/lib/settings";
import { fmtDateTime } from "@/lib/labels";
import { cn } from "@/lib/utils";
import type { IncidentAlert, IncidentDetail, Ticket, TicketStatus } from "@/types/api";
import { ErrorState, LoadingRows, Panel } from "@/components/app/common";
import { Pill } from "@/components/app/badges";
import {
  IncidentStatusPill, LevelMeter, PRIORITY, RiskRing, SeverityPill, TICKET_STATUS, TicketPill, VerdictPill,
} from "@/components/soc/soc";

export const Route = createFileRoute("/incidents/$id")({
  head: ({ params }) => ({ meta: [{ title: `${params.id} · SOC Investigator` }] }),
  component: IncidentPage,
});

function IncidentPage() {
  const { id } = Route.useParams();
  const q = useIncident(id);
  if (q.error) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!q.data) return <LoadingRows rows={8} />;
  return <IncidentView inc={q.data} />;
}

function IncidentView({ inc }: { inc: IncidentDetail }) {
  const { session } = useSettings();
  const actor = canAct(session);
  const re = useReinvestigate();
  const close = useCloseIncident();
  const r = inc.report;
  const busy = inc.status === "collecting" || inc.status === "investigating";

  return (
    <div className="space-y-5">
      <Link to="/incidents" className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
        <ArrowLeft className="size-3.5" /> Incidents
      </Link>

      {/* Bandeau */}
      <section className="glass glass-edge relative overflow-hidden p-6">
        <div className="pointer-events-none absolute -right-20 -top-24 size-72 rounded-full bg-attaque/10 blur-3xl" />
        <div className="relative flex flex-wrap items-start gap-6">
          <RiskRing score={inc.risk_score} size={104} />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-muted-foreground">{inc.id}</span>
              <IncidentStatusPill status={inc.status} />
              <VerdictPill verdict={inc.verdict} />
              <SeverityPill severity={inc.severity} />
              {inc.confidence != null ? <Pill tone="agent">confiance {Math.round(inc.confidence * 100)} %</Pill> : null}
            </div>
            <h1 className="font-display mt-2 text-2xl font-semibold leading-tight">{inc.title}</h1>
            <div className="mt-3 flex flex-wrap gap-2">
              {(inc.entities.hosts ?? []).map((h) => <Entity key={h} icon={<Server className="size-3" />} value={h} />)}
              {(inc.entities.ips ?? []).map((h) => <Entity key={h} icon={<Globe className="size-3" />} value={h} tone="attaque" />)}
              {(inc.entities.users ?? []).map((h) => <Entity key={h} icon={<User className="size-3" />} value={h} tone="ti" />)}
            </div>
            <div className="mt-3 text-xs text-muted-foreground">
              {inc.alert_count} alertes · niveau max {inc.max_level} · du {fmtDateTime(inc.first_seen ?? undefined)} au {fmtDateTime(inc.last_seen ?? undefined)}
              {inc.history.length > 1 ? ` · ${inc.history.length} investigations` : ""}
            </div>
          </div>
          <div className="flex flex-col items-end gap-2">
            {inc.investigation_id ? (
              <Button asChild variant="outline" size="sm">
                <Link to="/investigations/$id" params={{ id: inc.investigation_id }}>
                  <Bot /> Investigation détaillée
                </Link>
              </Button>
            ) : null}
            {actor ? (
              <div className="flex gap-2">
                <Button size="sm" variant="outline" disabled={busy || re.isPending} onClick={() => re.mutate(inc.id)}>
                  <RefreshCw /> Relancer
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy || inc.status === "closed" || close.isPending}
                  onClick={() => {
                    const reason = window.prompt("Motif de clôture (traçé dans l'audit) :", inc.verdict === "false_positive" ? "Faux positif confirmé" : "Traité");
                    if (reason !== null) close.mutate({ id: inc.id, reason });
                  }}
                >
                  <Lock /> Clore
                </Button>
              </div>
            ) : null}
          </div>
        </div>
        {busy ? <AgentProgress inc={inc} /> : null}
      </section>

      <div className="grid gap-5 xl:grid-cols-[1fr_420px]">
        <div className="space-y-5">
          <Panel title={<span className="flex items-center gap-2"><Workflow className="size-4 text-primary" /> Histoire de l'attaque</span>}>
            <Swimlanes alerts={inc.alerts} />
            {r?.timeline?.length ? <Storyline report={r} /> : null}
          </Panel>

          {r ? (
            <Panel title={<span className="flex items-center gap-2"><Bot className="size-4 text-agent-fg" /> Analyse de l'agent IA</span>}>
              {r.summary ? <p className="text-sm leading-relaxed">{r.summary}</p> : null}
              {r.correlation?.conclusion ? (
                <div className="mt-4 rounded-lg border border-ti/40 bg-ti/10 p-3 text-sm">
                  <div className="mb-1 text-xs font-semibold uppercase tracking-wider text-ti-fg">Corrélation</div>
                  {r.correlation.conclusion}
                  {r.correlation.caveat ? <div className="mt-1 text-xs text-muted-foreground">{r.correlation.caveat}</div> : null}
                </div>
              ) : null}
              {r.risk?.factors?.length ? (
                <div className="mt-4">
                  <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Facteurs de risque</div>
                  <ul className="grid gap-1.5 md:grid-cols-2">
                    {r.risk.factors.map((f) => (
                      <li key={f} className="flex items-start gap-2 text-sm">
                        <ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-attaque-fg" /> {f}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
              {r.techniques?.length ? (
                <div className="mt-5">
                  <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Techniques MITRE ATT&CK</div>
                  <div className="grid gap-2 md:grid-cols-2">
                    {r.techniques.map((t) => (
                      <a
                        key={t.technique_id}
                        href={`https://attack.mitre.org/techniques/${t.technique_id.replace(".", "/")}/`}
                        target="_blank"
                        rel="noreferrer"
                        className="group rounded-lg border border-border/70 bg-background/40 p-3 transition hover:border-ti/60"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-xs text-ti-fg">{t.technique_id}</span>
                          <span className="tabular text-[11px] text-muted-foreground">{Math.round(t.confidence * 100)} %</span>
                        </div>
                        <div className="mt-0.5 text-sm font-medium group-hover:text-ti-fg">{t.name}</div>
                        <div className="text-[11px] text-muted-foreground">{t.tactics.join(" · ")}</div>
                        <div className="mt-1.5 h-1 overflow-hidden rounded bg-border">
                          <div className="h-full bg-ti" style={{ width: `${Math.round(t.confidence * 100)}%` }} />
                        </div>
                      </a>
                    ))}
                  </div>
                </div>
              ) : null}
              {r.iocs?.filter((i) => i.verdict !== "unknown").length ? (
                <div className="mt-5">
                  <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Indicateurs</div>
                  <div className="flex flex-wrap gap-2">
                    {r.iocs.filter((i) => i.verdict !== "unknown").map((i) => (
                      <span key={`${i.type}:${i.value}`} className={cn("inline-flex items-center gap-1.5 rounded-lg border px-2 py-1 text-xs",
                        i.verdict === "malicious" ? "border-attaque/50 bg-attaque/10 text-attaque-fg" : i.verdict === "suspicious" ? "border-collecte/50 bg-collecte/10 text-collecte-fg" : "border-controle/50 bg-controle/10 text-controle-fg")}>
                        <Fingerprint className="size-3" /> <span className="font-mono">{i.value}</span> <span className="opacity-70">{i.sources.join(", ")}</span>
                      </span>
                    ))}
                  </div>
                </div>
              ) : null}
            </Panel>
          ) : (
            <Panel title="Analyse de l'agent IA">
              <p className="text-sm text-muted-foreground">
                {inc.status === "collecting" ? "Les alertes sont en cours de regroupement ; l'investigation démarrera automatiquement." : inc.status === "investigating" ? "L'agent enquête sur l'incident…" : inc.summary ?? "Pas de rapport."}
              </p>
            </Panel>
          )}

          <Panel title={`Alertes Wazuh corrélées (${inc.alerts.length})`} bodyClassName="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Horodatage</TableHead>
                  <TableHead>Règle</TableHead>
                  <TableHead>Niveau</TableHead>
                  <TableHead>Hôte</TableHead>
                  <TableHead>Description</TableHead>
                  <TableHead>ATT&CK</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {inc.alerts.map((a) => (
                  <TableRow key={a.id}>
                    <TableCell className="tabular whitespace-nowrap font-mono text-xs">{fmtDateTime(a.timestamp ?? undefined)}</TableCell>
                    <TableCell className="font-mono text-xs">{a.rule_id}</TableCell>
                    <TableCell><LevelMeter level={a.level} /></TableCell>
                    <TableCell className="text-xs">{a.host}</TableCell>
                    <TableCell className="max-w-[420px] text-sm">{a.description}</TableCell>
                    <TableCell className="font-mono text-[11px] text-ti-fg">{a.mitre.join(" ")}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Panel>
        </div>

        <div className="space-y-5">
          <TicketPanel ticket={inc.ticket_full} canEdit={actor} />
          {r?.recommendations?.length ? (
            <Panel title={<span className="flex items-center gap-2"><Target className="size-4 text-collecte-fg" /> Actions recommandées</span>}>
              <p className="mb-3 text-xs text-muted-foreground">Proposées par l'agent, jamais exécutées automatiquement : à valider par un analyste.</p>
              <ol className="space-y-2">
                {r.recommendations.map((x, i) => (
                  <li key={x} className="flex gap-2.5 text-sm">
                    <span className="font-display tabular grid size-5 shrink-0 place-items-center rounded-full bg-collecte/15 text-[11px] font-semibold text-collecte-fg">{i + 1}</span>
                    {x}
                  </li>
                ))}
              </ol>
            </Panel>
          ) : null}
          {r?.investigation_steps?.length ? (
            <Panel title="Étapes d'investigation suggérées">
              <ul className="space-y-2">
                {r.investigation_steps.map((x) => (
                  <li key={x} className="flex gap-2 text-sm">
                    <CircleCheck className="mt-0.5 size-3.5 shrink-0 text-agent-fg" /> {x}
                  </li>
                ))}
              </ul>
            </Panel>
          ) : null}
        </div>
      </div>
    </div>
  );
}

function Entity({ icon, value, tone }: { icon: React.ReactNode; value: string; tone?: "attaque" | "ti" }) {
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-lg border px-2 py-1 font-mono text-xs",
      tone === "attaque" ? "border-attaque/40 bg-attaque/10 text-attaque-fg" : tone === "ti" ? "border-ti/40 bg-ti/10 text-ti-fg" : "border-border bg-background/50")}>
      {icon} {value}
    </span>
  );
}

function AgentProgress({ inc }: { inc: IncidentDetail }) {
  const p = usePipeline();
  const quiet = p.data?.config.quiet_s ?? 45;
  return (
    <div className="relative mt-5 flex items-center gap-3 rounded-lg border border-primary/30 bg-primary/5 px-4 py-3 text-sm">
      <span className="live-dot size-2 rounded-full bg-primary text-primary" />
      {inc.status === "collecting" ? (
        <span>Regroupement des alertes : l'investigation démarre après {quiet} s sans nouvelle alerte.</span>
      ) : (
        <span>
          L'agent IA enquête{inc.run ? ` · ${inc.run.steps ?? 0} étape(s), ${inc.run.tool_calls ?? 0} appel(s) d'outils` : ""}…
        </span>
      )}
      <div className="ml-auto h-1 w-40 overflow-hidden rounded bg-border">
        <div className="indeterminate h-full w-1/3 rounded bg-primary" />
      </div>
    </div>
  );
}

/** Couloirs par hôte : chaque alerte est placée sur l'axe du temps, sa taille et sa couleur suivent son niveau. */
function Swimlanes({ alerts }: { alerts: IncidentAlert[] }) {
  const data = useMemo(() => {
    const pts = alerts.filter((a) => a.timestamp).map((a) => ({ ...a, t: Date.parse(a.timestamp!) }));
    const hosts = [...new Set(pts.map((p) => p.host ?? "?"))];
    const t0 = Math.min(...pts.map((p) => p.t));
    const t1 = Math.max(...pts.map((p) => p.t));
    return { pts, hosts, t0, t1: t1 === t0 ? t0 + 60_000 : t1 };
  }, [alerts]);
  const [hover, setHover] = useState<string | null>(null);
  if (!data.pts.length) return <p className="text-sm text-muted-foreground">Aucune alerte horodatée.</p>;
  const W = 800;
  const lane = 46;
  const H = data.hosts.length * lane + 30;
  const x = (t: number) => 110 + ((t - data.t0) / (data.t1 - data.t0)) * (W - 140);
  const hovered = data.pts.find((p) => p.id === hover);
  return (
    <div className="relative">
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label="Alertes de l'incident dans le temps, par hôte">
        {data.hosts.map((h, i) => (
          <g key={h}>
            <rect x="100" y={i * lane + 6} width={W - 110} height={lane - 12} rx="8" fill="var(--color-muted)" opacity="0.35" />
            <text x="92" y={i * lane + lane / 2 + 4} textAnchor="end" className="fill-muted-foreground font-mono" fontSize="11">{h}</text>
          </g>
        ))}
        {data.pts.map((p, n) => {
          const i = data.hosts.indexOf(p.host ?? "?");
          const color = p.level >= 12 ? "var(--color-attaque)" : p.level >= 7 ? "var(--color-collecte)" : "var(--color-primary)";
          const r = 3 + p.level * 0.45;
          return (
            <g key={p.id} onMouseEnter={() => setHover(p.id)} onMouseLeave={() => setHover(null)} style={{ cursor: "pointer" }}>
              <circle cx={x(p.t)} cy={i * lane + lane / 2} r={r + 5} fill={color} opacity={hover === p.id ? 0.25 : 0} />
              <circle cx={x(p.t)} cy={i * lane + lane / 2} r={r} fill={color} opacity="0.9" style={{ filter: `drop-shadow(0 0 4px ${color})` }}>
                <animate attributeName="r" from="0" to={r} dur="0.5s" begin={`${n * 0.03}s`} fill="freeze" />
              </circle>
            </g>
          );
        })}
        <text x="110" y={H - 6} className="fill-muted-foreground font-mono" fontSize="10">{new Date(data.t0).toLocaleTimeString("fr-FR")}</text>
        <text x={W - 30} y={H - 6} textAnchor="end" className="fill-muted-foreground font-mono" fontSize="10">{new Date(data.t1).toLocaleTimeString("fr-FR")}</text>
      </svg>
      <div className="mt-1 min-h-[36px] rounded-lg bg-background/40 px-3 py-2 text-xs">
        {hovered ? (
          <span>
            <span className="font-mono text-muted-foreground">{fmtDateTime(hovered.timestamp ?? undefined)}</span> · règle <span className="font-mono">{hovered.rule_id}</span> · niveau {hovered.level} — {hovered.description}
          </span>
        ) : (
          <span className="text-muted-foreground">Survolez une alerte : la taille et la couleur suivent le niveau Wazuh.</span>
        )}
      </div>
    </div>
  );
}

function Storyline({ report }: { report: NonNullable<IncidentDetail["report"]> }) {
  const KIND: Record<string, { label: string; cls: string }> = {
    observed: { label: "observé", cls: "bg-controle" },
    inferred: { label: "déduit", cls: "bg-agent" },
    hypothesis: { label: "hypothèse", cls: "bg-collecte" },
  };
  return (
    <ol className="relative mt-5 space-y-3 border-l border-border/70 pl-5">
      {report.timeline!.map((e, i) => {
        const k = KIND[e.kind] ?? KIND["observed"]!;
        return (
          <li key={`${e.timestamp}-${i}`} className="enter-up relative" style={{ animationDelay: `${i * 40}ms` }}>
            <span className={cn("absolute -left-[25px] top-1.5 size-2.5 rounded-full ring-4 ring-background", k.cls)} />
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <span className="tabular font-mono">{fmtDateTime(e.timestamp)}</span>
              {e.host ? <span>· {e.host}</span> : null}
              <span className="rounded bg-muted px-1.5 py-px text-[10px] uppercase tracking-wider">{k.label}</span>
              {e.techniques.map((t) => <span key={t} className="font-mono text-ti-fg">{t}</span>)}
            </div>
            <div className="mt-0.5 text-sm">{e.description}</div>
          </li>
        );
      })}
    </ol>
  );
}

const STATUS_OPTIONS: { v: TicketStatus; l: string }[] = [
  { v: "new", l: "Nouveau" }, { v: "assigned", l: "En cours (attribué)" }, { v: "planned", l: "En cours (planifié)" },
  { v: "waiting", l: "En attente" }, { v: "solved", l: "Résolu" }, { v: "closed", l: "Clos" },
];

function TicketPanel({ ticket, canEdit }: { ticket: Ticket | null; canEdit: boolean }) {
  const note = useTicketNote();
  const status = useTicketStatus();
  const [text, setText] = useState("");
  if (!ticket) {
    return (
      <Panel title="Ticket SOC">
        <p className="text-sm text-muted-foreground">Le ticket est ouvert automatiquement à la fin de l'investigation.</p>
      </Panel>
    );
  }
  const glpi = ticket.provider === "glpi";
  return (
    <section className="glass glass-edge overflow-hidden">
      <div className="bg-gradient-to-br from-primary/15 to-transparent px-5 py-4">
        <div className="flex items-center justify-between">
          <div className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">{glpi ? "Ticket GLPI" : "Ticket SOC"}</div>
          <TicketPill ticket={ticket} compact />
        </div>
        <div className="font-display mt-2 text-sm font-semibold leading-snug">{ticket.title}</div>
        <div className="mt-3 grid grid-cols-3 gap-2 text-center">
          <Stat label="Statut" value={<Pill tone={TICKET_STATUS[ticket.status] ?? "neutral"}>{ticket.status_label}</Pill>} />
          <Stat label="Priorité" value={<span className="text-sm font-medium">{PRIORITY[ticket.priority] ?? ticket.priority}</span>} />
          <Stat label="Synchro" value={<span className={cn("text-sm font-medium", ticket.sync_state === "error" && "text-attaque-fg")}>{{ synced: "à jour", pending: "en attente", error: "erreur", local: "local" }[ticket.sync_state]}</span>} />
        </div>
        {ticket.sync_error ? <p className="mt-2 rounded border border-attaque/40 bg-attaque/10 px-2 py-1 text-xs text-attaque-fg">{ticket.sync_error}</p> : null}
        {ticket.url ? (
          <Button asChild size="sm" className="mt-3 w-full">
            <a href={ticket.url} target="_blank" rel="noreferrer">
              <ExternalLink /> Ouvrir dans GLPI
            </a>
          </Button>
        ) : null}
      </div>
      <div className="space-y-3 px-5 py-4">
        {canEdit && !glpi ? (
          <Select value={ticket.status} onValueChange={(v) => status.mutate({ id: ticket.id, status: v as TicketStatus })}>
            <SelectTrigger className="h-9 bg-background/60" aria-label="Statut du ticket">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {STATUS_OPTIONS.map((o) => <SelectItem key={o.v} value={o.v}>{o.l}</SelectItem>)}
            </SelectContent>
          </Select>
        ) : null}
        <div className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Suivis ({ticket.followups.length})</div>
        <ol className="max-h-72 space-y-2 overflow-y-auto">
          {ticket.followups.map((f, i) => (
            <li key={`${f.at}-${i}`} className="rounded-lg border border-border/60 bg-background/40 p-2.5 text-xs">
              <div className="mb-1 flex justify-between text-muted-foreground">
                <span className="font-medium text-foreground">{f.author === "agent" ? "Agent IA" : f.author}</span>
                <span className="tabular">{fmtDateTime(f.at)}</span>
              </div>
              {/* Contenu produit par le service (échappé à la création) : affiché en texte brut */}
              <div className="leading-relaxed">{f.content.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim()}</div>
            </li>
          ))}
          {!ticket.followups.length ? <li className="text-xs text-muted-foreground">Aucun suivi.</li> : null}
        </ol>
        {canEdit ? (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (text.trim()) note.mutate({ id: ticket.id, text: text.trim() }, { onSuccess: () => setText("") });
            }}
            className="space-y-2"
          >
            <Textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="Ajouter une note au ticket…" rows={3} className="bg-background/60" />
            <Button type="submit" size="sm" variant="outline" className="w-full" disabled={!text.trim() || note.isPending}>
              <MessageSquarePlus /> Ajouter la note{glpi ? " (envoyée à GLPI)" : ""}
            </Button>
          </form>
        ) : null}
      </div>
    </section>
  );
}

function Stat({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="rounded-lg bg-background/40 px-2 py-2">
      <div className="text-[10px] uppercase tracking-wider text-muted-foreground">{label}</div>
      <div className="mt-1">{value}</div>
    </div>
  );
}
