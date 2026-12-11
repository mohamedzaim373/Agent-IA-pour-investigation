import { useMemo, useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import { ExternalLink, RefreshCw, Ticket as TicketIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { usePipeline, useReference, useSyncTickets, useTickets } from "@/lib/queries";
import { fmtAge, fmtDateTime } from "@/lib/labels";
import { cn } from "@/lib/utils";
import { EmptyState, ErrorState, LoadingRows, PageHeader, StatCard } from "@/components/app/common";
import { Pill } from "@/components/app/badges";
import { PRIORITY, TICKET_STATUS, VerdictPill } from "@/components/soc/soc";

export const Route = createFileRoute("/tickets")({
  head: () => ({ meta: [{ title: "Tickets SOC · SOC Investigator" }] }),
  component: TicketsPage,
});

function TicketsPage() {
  const q = useTickets();
  const p = usePipeline();
  const sync = useSyncTickets();
  const ref = useReference();
  const [f, setF] = useState("");
  // Filtres : statuts déclarés par le service (GLPI), avec leur nombre de tickets.
  const filters = useMemo(() => [{ v: "", l: "Tous", n: q.data?.length ?? 0 },
    ...(ref.data?.ticket_statuses ?? []).map((st) => ({ v: st.id as string, l: st.label, n: (q.data ?? []).filter((t) => t.status === st.id).length }))], [ref.data, q.data]);
  const list = useMemo(() => (q.data ?? []).filter((t) => !f || t.status === f), [q.data, f]);
  const all = q.data ?? [];
  const glpi = p.data?.config.ticketing === "glpi";

  return (
    <>
      <PageHeader
        title="Tickets SOC"
        description={
          glpi
            ? "Chaque incident investigué ouvre un ticket dans GLPI. Le statut est relu depuis GLPI ; les notes ajoutées ici y sont envoyées en suivi."
            : "Chaque incident investigué ouvre un ticket. Configurez TICKETING=glpi pour les créer dans GLPI."
        }
        actions={
          glpi ? (
            <Button size="sm" variant="outline" onClick={() => sync.mutate()} disabled={sync.isPending}>
              <RefreshCw className={cn(sync.isPending && "animate-spin")} /> Synchroniser GLPI
            </Button>
          ) : null
        }
      />
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatCard label="Tickets" value={all.length} tone="agent" hint={glpi ? "GLPI" : "dans l'application"} />
        <StatCard label="Nouveaux" value={all.filter((t) => t.status === "new").length} tone="collecte" hint="à prendre en charge" />
        <StatCard label="Priorité haute ou plus" value={all.filter((t) => t.priority >= 4).length} tone="attaque" />
        <StatCard label="Erreurs de synchronisation" value={all.filter((t) => t.sync_state === "error").length} tone="ti" hint="nouvelle tentative auto" />
      </div>

      <div className="mb-3 flex flex-wrap gap-1.5">
        {filters.map((x) => (
          <button
            key={x.v}
            type="button"
            onClick={() => setF(x.v)}
            className={cn("rounded-full border px-3 py-1 text-xs transition", f === x.v ? "border-primary bg-primary/15 text-primary" : "border-border text-muted-foreground hover:text-foreground")}
          >
            {x.l} <span className="tabular opacity-70">{x.n}</span>
          </button>
        ))}
      </div>

      {q.error ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : null}
      {q.isPending ? <LoadingRows rows={6} /> : null}
      {q.data && !list.length ? <EmptyState title="Aucun ticket" icon={<TicketIcon className="size-6" />}>Les tickets apparaissent à la fin de l'investigation des incidents.</EmptyState> : null}
      {list.length ? (
        <div className="glass overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Ticket</TableHead>
                <TableHead>Incident</TableHead>
                <TableHead>Verdict</TableHead>
                <TableHead>Priorité</TableHead>
                <TableHead>Statut</TableHead>
                <TableHead>Synchro</TableHead>
                <TableHead>Suivis</TableHead>
                <TableHead>Créé</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.map((t) => (
                <TableRow key={t.id}>
                  <TableCell>
                    <div className="font-mono text-xs">{t.provider === "glpi" && t.external_id ? `GLPI #${t.external_id}` : t.id}</div>
                    <div className="max-w-[360px] truncate text-xs text-muted-foreground" title={t.title}>{t.title}</div>
                  </TableCell>
                  <TableCell>
                    <Link to="/incidents/$id" params={{ id: t.incident_id }} className="text-sm hover:text-primary hover:underline">
                      {t.incident?.title ?? t.incident_id}
                    </Link>
                    <div className="font-mono text-[11px] text-muted-foreground">{t.incident_id} · {t.incident?.alert_count ?? "?"} alertes</div>
                  </TableCell>
                  <TableCell><VerdictPill verdict={t.incident?.verdict} /></TableCell>
                  <TableCell>
                    <span className={cn("inline-flex items-center gap-1.5 text-xs", t.priority >= 5 ? "text-attaque-fg" : t.priority >= 4 ? "text-collecte-fg" : "")}>
                      <span className="flex gap-[2px]">
                        {[1, 2, 3, 4, 5, 6].map((n) => (
                          <span key={n} className={cn("h-3 w-1 rounded-sm", n <= t.priority ? (t.priority >= 5 ? "bg-attaque" : t.priority >= 4 ? "bg-collecte" : "bg-primary") : "bg-border")} />
                        ))}
                      </span>
                      {PRIORITY[t.priority]}
                    </span>
                  </TableCell>
                  <TableCell><Pill tone={TICKET_STATUS[t.status] ?? "neutral"}>{t.status_label}</Pill></TableCell>
                  <TableCell className="text-xs">
                    <span className={cn(t.sync_state === "error" && "text-attaque-fg")} title={t.sync_error ?? ""}>
                      {{ synced: "à jour", pending: "en attente", error: "erreur", local: "local" }[t.sync_state]}
                    </span>
                  </TableCell>
                  <TableCell className="tabular text-xs">{t.followups.length}</TableCell>
                  <TableCell className="text-xs text-muted-foreground" title={fmtDateTime(t.created_at)}>il y a {fmtAge(t.created_at)}</TableCell>
                  <TableCell>
                    {t.url ? (
                      <a href={t.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-xs text-primary hover:underline">
                        GLPI <ExternalLink className="size-3" />
                      </a>
                    ) : null}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      ) : null}
    </>
  );
}
