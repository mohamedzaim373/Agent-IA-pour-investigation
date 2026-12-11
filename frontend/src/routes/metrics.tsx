import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useAlerts, useConnectors, useInvestigations, useReference, useStats } from "@/lib/queries";
import { fmtDateTime, fmtDuration, shortId } from "@/lib/labels";
import { AutonomyBadge, ConnectorDot, LevelBadge, StatusBadge, VerdictBadge } from "@/components/app/badges";
import { EmptyState, ErrorState, LoadingRows, PageHeader, Panel, StatCard } from "@/components/app/common";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/metrics")({
  head: () => ({ meta: [{ title: "Indicateurs · SOC Investigator" }] }),
  component: Dashboard,
});

function Dashboard() {
  const invs = useInvestigations();
  const alerts = useAlerts({ status: "nouvelle" });
  const stats = useStats();
  const connectors = useConnectors();

  const list = invs.data ?? [];
  const st = stats.data;
  const ref = useReference();
  const untreated = alerts.data ?? [];
  const n = (k: string) => st?.by_verdict[k] ?? 0;
  const running = (st?.by_status["running"] ?? 0) + (st?.by_status["queued"] ?? 0);

  const verdicts = [
    { key: "vrai_positif", label: "Vrai positif", n: n("true_positive"), cls: "bg-attaque" },
    { key: "faux_positif", label: "Faux positif", n: n("false_positive"), cls: "bg-controle" },
    { key: "a_approfondir", label: "À approfondir", n: n("needs_investigation"), cls: "bg-collecte" },
    { key: "aucun", label: "Sans verdict (en cours ou interrompue)", n: n("none"), cls: "bg-muted-foreground/60" },
  ];
  const maxV = Math.max(1, ...verdicts.map((v) => v.n));

  return (
    <>
      <PageHeader title="Indicateurs" description="Mesures des investigations menées par l'agent, des validations humaines et de l'état des sources." />

      {stats.error ? (
        <ErrorState error={stats.error} onRetry={() => void stats.refetch()} />
      ) : (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-8">
          <StatCard label="Alertes à traiter" value={st ? st.alerts_new : "…"} tone="collecte" hint="file Wazuh" />
          <StatCard label="En cours" value={st ? running : "…"} tone="agent" />
          <StatCard label="En attente de validation" value={st ? st.pending_approvals : "…"} tone="collecte" hint="demandes d'approbation" />
          <StatCard label="Terminées" value={st ? (st.by_status["completed"] ?? 0) + (st.by_status["stopped"] ?? 0) : "…"} tone="controle" hint={st ? `${st.investigations} au total` : undefined} />
          <StatCard label="Durée moyenne" value={st ? fmtDuration(st.avg_duration_s) : "…"} hint={ref.data ? `objectif < ${fmtDuration(ref.data.objectives.max_duration_s)}` : undefined} />
          <StatCard label="Appels d'outils moyens" value={st ? st.avg_tool_calls.toFixed(1).replace(".", ",") : "…"} hint="par investigation close" />
          <StatCard label="Actions bloquées" value={st ? st.blocked_actions : "…"} tone="attaque" hint="refusées par la passerelle" />
          <StatCard label="Injections détectées" value={st ? st.injections_detected : "…"} tone="attaque" hint="contenu balisé comme donnée" />
        </div>
      )}

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Panel
          title="Investigations récentes"
          className="xl:col-span-2"
          bodyClassName="p-0"
          actions={
            <Link to="/investigations" className="inline-flex items-center gap-1 text-xs text-primary hover:underline">
              Tout voir <ArrowRight className="size-3" />
            </Link>
          }
        >
          {invs.isPending ? (
            <LoadingRows className="p-4" />
          ) : list.length === 0 ? (
            <div className="p-4">
              <EmptyState title="Aucune investigation">Lancez une investigation depuis l'écran Alertes.</EmptyState>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Investigation</TableHead>
                  <TableHead>Alerte</TableHead>
                  <TableHead>Statut</TableHead>
                  <TableHead>Verdict</TableHead>
                  <TableHead>Niveau</TableHead>
                  <TableHead>Début</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.slice(0, 6).map((i) => (
                  <TableRow key={i.id}>
                    <TableCell>
                      <Link to="/investigations/$id" params={{ id: i.id }} title={i.id} className="whitespace-nowrap font-mono text-xs font-medium text-primary hover:underline">
                        {shortId(i.id)}
                      </Link>
                    </TableCell>
                    <TableCell className="max-w-[260px]">
                      <div className="flex items-center gap-2">
                        <LevelBadge level={i.alert.rule_level} />
                        <span className="truncate text-sm">{i.alert.description}</span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <StatusBadge status={i.status} />
                    </TableCell>
                    <TableCell>
                      <VerdictBadge verdict={i.verdict} />
                    </TableCell>
                    <TableCell>
                      <AutonomyBadge level={i.autonomy_level} />
                    </TableCell>
                    <TableCell className="tabular whitespace-nowrap pr-4 text-xs text-muted-foreground">{fmtDateTime(i.started_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Panel>

        <Panel title="Répartition des verdicts">
          {stats.isPending ? (
            <LoadingRows rows={4} />
          ) : (
            <ul className="space-y-3" aria-label="Nombre d'investigations par verdict">
              {verdicts.map((v) => (
                <li key={v.key}>
                  <div className="mb-1 flex items-baseline justify-between text-sm">
                    <span>{v.label}</span>
                    <span className="tabular font-mono text-xs text-muted-foreground">{v.n}</span>
                  </div>
                  <div className="h-2.5 overflow-hidden rounded-r bg-muted" title={`${v.label} : ${v.n}`}>
                    <div className={cn("h-full rounded-r", v.cls)} style={{ width: `${(v.n / maxV) * 100}%` }} />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel
          title={`Alertes non traitées (${untreated.length})`}
          className="xl:col-span-2"
          bodyClassName="p-0"
          actions={
            <Link to="/alerts" className="inline-flex items-center gap-1 text-xs text-primary hover:underline">
              Ouvrir les alertes <ArrowRight className="size-3" />
            </Link>
          }
        >
          {alerts.isPending ? (
            <LoadingRows className="p-4" />
          ) : alerts.error ? (
            <div className="p-4">
              <ErrorState error={alerts.error} onRetry={() => void alerts.refetch()} />
            </div>
          ) : untreated.length === 0 ? (
            <div className="p-4">
              <EmptyState title="Aucune alerte en attente">Toutes les alertes reçues ont été investiguées ou classées.</EmptyState>
            </div>
          ) : (
            <Table>
              <TableBody>
                {untreated.slice(0, 6).map((a) => (
                  <TableRow key={a.id}>
                    <TableCell className="w-12">
                      <LevelBadge level={a.rule_level} />
                    </TableCell>
                    <TableCell className="text-sm">{a.description}</TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">{a.host}</TableCell>
                    <TableCell className="tabular whitespace-nowrap text-right text-xs text-muted-foreground">{fmtDateTime(a.timestamp || undefined)}</TableCell>
                    <TableCell className="w-24 text-right">
                      <Link to="/alerts" search={{ alert: a.id }} className="text-xs text-primary hover:underline">
                        Traiter
                      </Link>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Panel>

        <Panel title="État des connecteurs">
          {connectors.isPending ? (
            <LoadingRows rows={6} />
          ) : connectors.error ? (
            <ErrorState error={connectors.error} onRetry={() => void connectors.refetch()} />
          ) : (
            <ul className="divide-y">
              {(connectors.data ?? []).map((c) => (
                <li key={c.name} className="flex items-center justify-between py-1.5 text-sm">
                  <span className="flex items-center gap-2">
                    <ConnectorDot status={c.status} />
                    {c.name}
                  </span>
                  <span className={cn("tabular font-mono text-xs", c.status === "ok" ? "text-muted-foreground" : "text-collecte-fg")} title={c.detail}>
                    {c.status === "hors_ligne" ? "hors ligne" : `${Math.round(c.latency_ms)} ms`}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </>
  );
}
