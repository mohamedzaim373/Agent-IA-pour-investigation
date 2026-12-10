import { useMemo, useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import { Bot, CheckCircle2, Columns3, Flame, List, Lock, Radio, Search, Server } from "lucide-react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useIncidents } from "@/lib/queries";
import { fmtAge, fmtDateTime } from "@/lib/labels";
import { cn } from "@/lib/utils";
import type { Incident, IncidentStatus } from "@/types/api";
import { EmptyState, ErrorState, LoadingRows, PageHeader } from "@/components/app/common";
import { IncidentStatusPill, LevelMeter, RiskRing, SEVERITY, SeverityPill, TicketPill, VerdictPill } from "@/components/soc/soc";

export const Route = createFileRoute("/incidents/")({
  head: () => ({ meta: [{ title: "Incidents · SOC Investigator" }] }),
  component: IncidentsPage,
});

const COLUMNS: { status: IncidentStatus[]; title: string; hint: string; icon: React.ReactNode; tone: string }[] = [
  { status: ["collecting"], title: "Regroupement", hint: "alertes en cours de corrélation", icon: <Radio className="size-4" />, tone: "text-collecte-fg" },
  { status: ["investigating"], title: "Investigation IA", hint: "l'agent enquête", icon: <Bot className="size-4" />, tone: "text-agent-fg" },
  { status: ["investigated", "error"], title: "Investigués", hint: "ticket ouvert, à traiter", icon: <CheckCircle2 className="size-4" />, tone: "text-controle-fg" },
  { status: ["closed"], title: "Clos", hint: "traités par un analyste", icon: <Lock className="size-4" />, tone: "text-muted-foreground" },
];

function IncidentsPage() {
  const q = useIncidents();
  const [view, setView] = useState<"board" | "list">("board");
  const [text, setText] = useState("");
  const list = useMemo(() => {
    const n = text.trim().toLowerCase();
    const all = q.data ?? [];
    if (!n) return all;
    return all.filter((i) =>
      [i.id, i.title, ...(i.entities.hosts ?? []), ...(i.entities.ips ?? []), ...(i.entities.users ?? []), ...i.rules, ...i.mitre, i.ticket?.external_id ?? ""]
        .join(" ").toLowerCase().includes(n),
    );
  }, [q.data, text]);

  return (
    <>
      <PageHeader
        title="Incidents"
        description="Chaque incident regroupe les alertes Wazuh qui partagent un hôte, une adresse IP ou un compte. L'agent IA l'investigue automatiquement puis ouvre son ticket."
        actions={
          <>
            <div className="flex h-9 items-center gap-2 rounded-lg border bg-background/60 px-3">
              <Search className="size-4 text-muted-foreground" />
              <input
                value={text}
                onChange={(e) => setText(e.target.value)}
                placeholder="Hôte, IP, compte, règle, technique…"
                className="w-64 bg-transparent text-sm outline-none placeholder:text-muted-foreground/70"
                aria-label="Filtrer les incidents"
              />
            </div>
            <div className="flex rounded-lg border bg-background/60 p-0.5">
              {(["board", "list"] as const).map((v) => (
                <button
                  key={v}
                  type="button"
                  onClick={() => setView(v)}
                  className={cn("flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs", view === v ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground")}
                  aria-pressed={view === v}
                >
                  {v === "board" ? <Columns3 className="size-3.5" /> : <List className="size-3.5" />}
                  {v === "board" ? "Tableau" : "Liste"}
                </button>
              ))}
            </div>
          </>
        }
      />

      {q.error ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : null}
      {q.isPending ? <LoadingRows rows={6} /> : null}
      {q.data && !q.data.length ? (
        <EmptyState title="Aucun incident" icon={<Flame className="size-6" />}>
          Les alertes Wazuh de niveau suffisant ouvrent un incident automatiquement. En laboratoire simulé, rejouez une attaque depuis le centre d'opérations.
        </EmptyState>
      ) : null}

      {q.data?.length ? (
        view === "board" ? (
          <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-4">
            {COLUMNS.map((col) => {
              const items = list.filter((i) => col.status.includes(i.status));
              return (
                <section key={col.title} className="flex min-h-[200px] flex-col rounded-xl border border-border/60 bg-card/30 p-2">
                  <header className="flex items-center justify-between px-2 py-2">
                    <div className={cn("flex items-center gap-2 font-display text-sm font-semibold", col.tone)}>
                      {col.icon} {col.title}
                    </div>
                    <span className="tabular rounded-full bg-muted px-2 text-xs text-muted-foreground">{items.length}</span>
                  </header>
                  <p className="px-2 pb-2 text-[11px] text-muted-foreground">{col.hint}</p>
                  <div className="space-y-2">
                    {items.map((i) => (
                      <BoardCard key={i.id} inc={i} />
                    ))}
                  </div>
                </section>
              );
            })}
          </div>
        ) : (
          <div className="glass overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Incident</TableHead>
                  <TableHead>Statut</TableHead>
                  <TableHead>Verdict</TableHead>
                  <TableHead>Hôtes</TableHead>
                  <TableHead className="text-right">Alertes</TableHead>
                  <TableHead>Niveau</TableHead>
                  <TableHead className="text-right">Risque</TableHead>
                  <TableHead>Ticket</TableHead>
                  <TableHead>Mis à jour</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((i) => (
                  <TableRow key={i.id}>
                    <TableCell className="max-w-[340px]">
                      <Link to="/incidents/$id" params={{ id: i.id }} className="font-medium hover:text-primary hover:underline">
                        {i.title}
                      </Link>
                      <div className="font-mono text-[11px] text-muted-foreground">{i.id}</div>
                    </TableCell>
                    <TableCell><IncidentStatusPill status={i.status} /></TableCell>
                    <TableCell><VerdictPill verdict={i.verdict} /></TableCell>
                    <TableCell className="text-xs">{(i.entities.hosts ?? []).join(", ")}</TableCell>
                    <TableCell className="tabular text-right">{i.alert_count}</TableCell>
                    <TableCell><LevelMeter level={i.max_level} /></TableCell>
                    <TableCell className="tabular text-right font-medium">{i.risk_score ?? "—"}</TableCell>
                    <TableCell><TicketPill ticket={i.ticket} compact /></TableCell>
                    <TableCell className="text-xs text-muted-foreground" title={fmtDateTime(i.updated_at)}>il y a {fmtAge(i.updated_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )
      ) : null}
    </>
  );
}

function BoardCard({ inc }: { inc: Incident }) {
  const color = SEVERITY[inc.severity ?? ""]?.color ?? (inc.max_level >= 12 ? "var(--color-attaque)" : inc.max_level >= 7 ? "var(--color-collecte)" : "var(--color-border)");
  return (
    <Link
      to="/incidents/$id"
      params={{ id: inc.id }}
      className="glass enter-up group relative block overflow-hidden p-3 transition hover:border-primary/50"
    >
      <span className="absolute inset-x-0 top-0 h-[2px]" style={{ background: color, boxShadow: `0 0 12px ${color}` }} />
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="font-mono text-[10px] text-muted-foreground">{inc.id}</div>
          <div className="mt-0.5 line-clamp-2 text-sm font-medium leading-snug group-hover:text-primary">{inc.title}</div>
        </div>
        {inc.risk_score != null ? <RiskRing score={inc.risk_score} size={44} label="" /> : null}
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-1.5">
        {inc.verdict ? <VerdictPill verdict={inc.verdict} /> : null}
        <SeverityPill severity={inc.severity} />
        {inc.status === "error" ? <IncidentStatusPill status="error" /> : null}
      </div>
      <div className="mt-2 flex items-center justify-between text-[11px] text-muted-foreground">
        <span className="inline-flex items-center gap-1 truncate">
          <Server className="size-3" /> {(inc.entities.hosts ?? []).join(", ")} · {inc.alert_count} alertes
        </span>
        <LevelMeter level={inc.max_level} />
      </div>
      {inc.ticket ? (
        <div className="mt-2 border-t border-border/50 pt-2">
          <TicketPill ticket={inc.ticket} compact />
        </div>
      ) : null}
    </Link>
  );
}
