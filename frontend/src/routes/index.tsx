import { useMemo, useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowUpRight, BellRing, Bot, Flame, Play, RefreshCw, Server, Sparkles, Ticket, Radio } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useAlerts, useIncidents, useLabScenarios, usePipeline, usePollWazuh, useReplay } from "@/lib/queries";
import { useSettings } from "@/lib/settings";
import { fmtAge, fmtDateTime } from "@/lib/labels";
import { cn } from "@/lib/utils";
import type { Incident } from "@/types/api";
import { ErrorState } from "@/components/app/common";
import {
  EventFeed, IncidentStatusPill, LevelMeter, PipelineFlow, RiskRing, SEVERITY, TicketPill, VerdictPill, usePipelineFeed,
} from "@/components/soc/soc";

export const Route = createFileRoute("/")({
  head: () => ({ meta: [{ title: "Centre d'opérations · SOC Investigator" }] }),
  component: OpsCenter,
});

function greeting() {
  const h = new Date().getHours();
  return h < 6 ? "Bonne nuit" : h < 18 ? "Bonjour" : "Bonsoir";
}

function OpsCenter() {
  const { session } = useSettings();
  const pipeline = usePipeline();
  const incidents = useIncidents();
  const alerts = useAlerts({});
  const feed = usePipelineFeed();
  const p = pipeline.data;
  const list = incidents.data ?? [];
  const open = list.filter((i) => i.status !== "closed");
  const by = p?.incidents.by_status ?? {};

  const threat = useMemo(() => {
    const scores = open.map((i) => i.risk_score ?? (i.max_level >= 12 ? 70 : i.max_level >= 7 ? 40 : 15));
    return scores.length ? Math.max(...scores) : 0;
  }, [open]);

  const techniques = useMemo(() => {
    const m = new Map<string, number>();
    for (const i of open) for (const t of i.mitre) m.set(t, (m.get(t) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 14);
  }, [open]);

  return (
    <div className="space-y-5">
      {/* En-tête */}
      <section className="glass glass-edge relative overflow-hidden px-6 py-5">
        <div className="pointer-events-none absolute -right-10 -top-16 size-64 rounded-full bg-primary/15 blur-3xl" />
        <div className="relative flex flex-wrap items-center justify-between gap-5">
          <div className="flex items-center gap-5">
            <RiskRing score={threat} size={84} label="menace" />
            <div>
              <div className="text-sm text-muted-foreground">
                {greeting()}, {session?.user.name.split(" ")[0]}
              </div>
              <h1 className="font-display text-3xl font-semibold">Centre d'opérations</h1>
              <p className="mt-1 max-w-xl text-sm text-muted-foreground">
                {p
                  ? `${p.incidents.open} incident(s) ouvert(s). Les alertes Wazuh sont regroupées pendant ${p.config.quiet_s} s, puis l'agent IA enquête (niveau ${p.config.autonomy}) et ouvre le ticket ${p.config.ticketing === "glpi" ? "GLPI" : "SOC"}.`
                  : "Chargement de l'état de la chaîne…"}
              </p>
            </div>
          </div>
          {p ? <SourceControl backend={p.config.backend} poll={p.config.poll} /> : null}
        </div>
      </section>

      {pipeline.error ? <ErrorState error={pipeline.error} onRetry={() => void pipeline.refetch()} /> : null}

      {/* Chaîne */}
      <PipelineFlow
        stages={[
          {
            key: "alerts", label: "Alertes Wazuh reçues", value: alerts.data?.length ?? "…", icon: <BellRing className="size-4" />,
            tone: "bg-collecte/15 text-collecte-fg", hint: p?.config.backend === "live" ? "webhook + lecture de l'indexeur" : "laboratoire simulé et rejeux",
            active: feed.events.slice(0, 5).some((e) => e.type === "alert" && Date.now() - Date.parse(e.at) < 15_000),
          },
          {
            key: "incidents", label: "Incidents corrélés", value: p?.incidents.open ?? "…", icon: <Flame className="size-4" />,
            tone: "bg-attaque/15 text-attaque-fg", hint: `${by["collecting"] ?? 0} en regroupement · fenêtre ${p?.config.window_min ?? "…"} min`,
            active: (by["collecting"] ?? 0) > 0,
          },
          {
            key: "agent", label: "Investigations IA", value: by["investigated"] ?? 0, icon: <Bot className="size-4" />,
            tone: "bg-agent/15 text-agent-fg", hint: `${by["investigating"] ?? 0} en cours · LLM ${p?.config.llm ?? "…"}`,
            active: (by["investigating"] ?? 0) > 0,
          },
          {
            key: "tickets", label: "Tickets SOC", value: p?.tickets.total ?? "…", icon: <Ticket className="size-4" />,
            tone: "bg-primary/15 text-primary", hint: p?.config.ticketing === "glpi" ? "créés dans GLPI" : "gérés dans l'application",
          },
        ]}
      />

      <div className="grid gap-5 xl:grid-cols-[1fr_400px]">
        <div className="space-y-5">
          {/* Incidents actifs */}
          <section>
            <div className="mb-3 flex items-center justify-between">
              <h2 className="font-display text-lg font-semibold">Incidents actifs</h2>
              <Link to="/incidents" className="inline-flex items-center gap-1 text-xs text-primary hover:underline">
                Tous les incidents <ArrowUpRight className="size-3" />
              </Link>
            </div>
            {open.length ? (
              <div className="grid gap-3 md:grid-cols-2">
                {open.slice(0, 6).map((i, n) => (
                  <IncidentCard key={i.id} inc={i} delay={n * 50} />
                ))}
              </div>
            ) : (
              <div className="glass flex flex-col items-center gap-3 px-6 py-12 text-center">
                <div className="grid size-12 place-items-center rounded-full bg-controle/15 text-controle-fg">
                  <Sparkles className="size-5" />
                </div>
                <div className="font-display text-lg font-semibold">Aucun incident ouvert</div>
                <p className="max-w-md text-sm text-muted-foreground">
                  {p?.config.backend === "simulation"
                    ? "Rejouez une attaque du laboratoire : ses alertes traverseront la chaîne comme si Wazuh les envoyait."
                    : "Les prochaines alertes Wazuh au-dessus du seuil ouvriront un incident automatiquement."}
                </p>
              </div>
            )}
          </section>

          {/* Techniques */}
          <section className="glass p-5">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-sm font-semibold">Techniques ATT&CK observées sur les incidents ouverts</h2>
              <span className="text-xs text-muted-foreground">règles Wazuh</span>
            </div>
            {techniques.length ? (
              <div className="mt-3 flex flex-wrap gap-2">
                {techniques.map(([t, n]) => (
                  <span
                    key={t}
                    className="rounded-lg border border-ti/40 bg-ti/10 px-2.5 py-1 font-mono text-xs text-ti-fg"
                    style={{ fontSize: `${Math.min(15, 11 + n * 1.5)}px` }}
                  >
                    {t}
                    {n > 1 ? <span className="ml-1 opacity-60">×{n}</span> : null}
                  </span>
                ))}
              </div>
            ) : (
              <p className="mt-3 text-sm text-muted-foreground">Aucune technique pour le moment.</p>
            )}
          </section>
        </div>

        {/* Flux en direct */}
        <aside className="glass flex max-h-[calc(100vh-7rem)] flex-col xl:sticky xl:top-20">
          <header className="flex items-center justify-between border-b border-border/60 px-4 py-3">
            <h2 className="font-display flex items-center gap-2 text-sm font-semibold">
              <span className="live-dot size-2 rounded-full bg-attaque text-attaque" /> En direct
            </h2>
            <span className="text-[11px] text-muted-foreground">alertes · incidents · agent · tickets</span>
          </header>
          <div className="flex-1 overflow-y-auto p-2">
            {feed.error ? <ErrorState error={feed.error} /> : <EventFeed events={feed.events} />}
          </div>
        </aside>
      </div>
    </div>
  );
}

function IncidentCard({ inc, delay }: { inc: Incident; delay: number }) {
  const sev = SEVERITY[inc.severity ?? ""];
  const color = sev?.color ?? (inc.max_level >= 12 ? "var(--color-attaque)" : inc.max_level >= 7 ? "var(--color-collecte)" : "var(--color-primary)");
  return (
    <Link
      to="/incidents/$id"
      params={{ id: inc.id }}
      className="glass enter-up group relative block overflow-hidden p-4 transition hover:-translate-y-0.5 hover:border-primary/50"
      style={{ animationDelay: `${delay}ms` }}
    >
      <span className="absolute inset-y-0 left-0 w-1" style={{ background: color, boxShadow: `0 0 18px ${color}` }} />
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <IncidentStatusPill status={inc.status} />
            {inc.verdict ? <VerdictPill verdict={inc.verdict} /> : null}
          </div>
          <h3 className="font-display mt-2 line-clamp-2 font-semibold leading-snug group-hover:text-primary">{inc.title}</h3>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1">
              <Server className="size-3" /> {(inc.entities.hosts ?? []).join(", ") || "—"}
            </span>
            <span>{inc.alert_count} alertes</span>
            <LevelMeter level={inc.max_level} />
          </div>
        </div>
        {inc.risk_score != null ? <RiskRing score={inc.risk_score} size={56} /> : <Scanning status={inc.status} />}
      </div>
      <div className="mt-3 flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-t border-border/50 pt-2.5 text-xs">
        <TicketPill ticket={inc.ticket} compact />
        <span className="ml-auto whitespace-nowrap font-mono text-[11px] text-muted-foreground" title={`${inc.id} · ${fmtDateTime(inc.updated_at)}`}>
          {inc.id.replace(/^INC-\d{8}-/, "")} · {fmtAge(inc.updated_at)}
        </span>
      </div>
    </Link>
  );
}

function Scanning({ status }: { status: string }) {
  return (
    <div className="relative grid size-14 shrink-0 place-items-center" title={status === "investigating" ? "Investigation en cours" : "Regroupement des alertes"}>
      <svg viewBox="0 0 56 56" className="absolute inset-0">
        <circle cx="28" cy="28" r="24" fill="none" stroke="var(--color-border)" strokeWidth="2" />
        <g className="radar-sweep">
          <path d="M28 28 L52 28 A24 24 0 0 0 45 11 Z" fill="var(--color-primary)" opacity="0.35" />
        </g>
      </svg>
      {status === "investigating" ? <Bot className="relative size-5 text-agent-fg" /> : <Radio className="relative size-5 text-collecte-fg" />}
    </div>
  );
}

function SourceControl({ backend, poll }: { backend: string; poll: { enabled: boolean; last_run: string | null; last_error: string | null; fetched: number } }) {
  const scenarios = useLabScenarios();
  const replay = useReplay();
  const pollNow = usePollWazuh();
  // Scénario proposé : celui qui envoie le plus d'alertes dans la chaîne (attaque en plusieurs étapes).
  const replayable = (scenarios.data ?? []).filter((s) => s.replay_alerts > 0);
  const best = replayable.reduce<typeof replayable[number] | undefined>((a, b) => (!a || b.replay_alerts > a.replay_alerts ? b : a), undefined);
  const [chosen, setSid] = useState<string | null>(null);
  const sid = chosen ?? best?.id ?? "";
  if (backend === "live") {
    return (
      <div className="flex flex-col items-end gap-2">
        <div className="flex items-center gap-2 text-xs">
          <span className={cn("live-dot size-2 rounded-full", poll.last_error ? "bg-attaque text-attaque" : "bg-controle text-controle")} />
          {poll.last_error ? <span className="text-attaque-fg">Wazuh injoignable : {poll.last_error}</span> : <span>Wazuh connecté · lu {poll.last_run ? fmtAge(poll.last_run) : "—"}</span>}
        </div>
        <Button size="sm" variant="outline" onClick={() => pollNow.mutate()} disabled={pollNow.isPending}>
          <RefreshCw className={cn(pollNow.isPending && "animate-spin")} /> Lire Wazuh maintenant
        </Button>
      </div>
    );
  }
  return (
    <div className="flex flex-col items-end gap-2">
      <div className="text-xs text-muted-foreground">Laboratoire simulé : rejouer une attaque dans la chaîne</div>
      <div className="flex items-center gap-2">
        <Select value={sid || undefined} onValueChange={setSid}>
          <SelectTrigger className="h-9 w-64 bg-background/60">
            <SelectValue placeholder="Scénario" />
          </SelectTrigger>
          <SelectContent>
            {replayable.map((s) => (
              <SelectItem key={s.id} value={s.id}>
                {s.id} · {s.name} ({s.replay_alerts} alertes)
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button size="sm" onClick={() => sid && replay.mutate({ scenario: sid })} disabled={replay.isPending || !sid}>
          <Play /> Rejouer
        </Button>
      </div>
    </div>
  );
}
