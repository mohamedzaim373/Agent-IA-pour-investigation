import { useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowLeft, Octagon, Radio } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { Investigation } from "@/types/api";
import { useInvestigation, useStop } from "@/lib/queries";
import { useInvestigationStream, type StreamState } from "@/lib/events";
import { fmtDateTime } from "@/lib/labels";
import { canAct, useSettings } from "@/lib/settings";
import { AutonomyBadge, LevelBadge, StatusBadge, VerdictBadge } from "@/components/app/badges";
import { BudgetGauges } from "@/components/app/BudgetGauges";
import { ErrorState, LoadingRows, Panel } from "@/components/app/common";
import { EvidenceScope } from "@/components/app/evidence";
import { MotifDialog } from "@/components/app/MotifDialog";
import { LiveTab } from "@/components/investigation/LiveTab";
import { AttackTab, ObservablesTab, TimelineTab } from "@/components/investigation/EvidenceTabs";
import { ReportTab, TraceTab } from "@/components/investigation/ReportTab";
import { cn } from "@/lib/utils";

const TABS = ["direct", "observables", "chronologie", "attack", "rapport", "tracabilite"] as const;
type Tab = (typeof TABS)[number];

export const Route = createFileRoute("/investigations/$id")({
  validateSearch: (s: Record<string, unknown>): { tab?: Tab } => (TABS.includes(s["tab"] as Tab) ? { tab: s["tab"] as Tab } : {}),
  head: ({ params }) => ({ meta: [{ title: `${params.id} · SOC Investigator` }] }),
  component: InvestigationPage,
});

function InvestigationPage() {
  const { id } = Route.useParams();
  const { tab } = Route.useSearch();
  const navigate = Route.useNavigate();
  const q = useInvestigation(id);
  const active = q.data?.status === "en_cours" || q.data?.status === "en_attente_validation";
  const stream = useInvestigationStream(id, !!active);

  if (q.error) {
    return (
      <div className="space-y-4">
        <BackLink />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </div>
    );
  }
  if (q.isPending) return <LoadingRows rows={10} />;
  const inv = q.data;

  return (
    <EvidenceScope investigationId={inv.id}>
    <div className="space-y-4">
      <Header inv={inv} stream={stream} active={!!active} />
      <Panel className="no-print" bodyClassName="py-3">
        <BudgetGauges budget={inv.budget} />
      </Panel>
      <Tabs value={tab ?? "direct"} onValueChange={(v) => void navigate({ search: { tab: v as Tab }, replace: true })}>
        <TabsList className="no-print">
          <TabsTrigger value="direct">Suivi en direct</TabsTrigger>
          <TabsTrigger value="observables">Observables</TabsTrigger>
          <TabsTrigger value="chronologie">Chronologie</TabsTrigger>
          <TabsTrigger value="attack">ATT&CK</TabsTrigger>
          <TabsTrigger value="rapport">Rapport</TabsTrigger>
          <TabsTrigger value="tracabilite">Traçabilité</TabsTrigger>
        </TabsList>
        <TabsContent value="direct" className="mt-4">
          <LiveTab inv={inv} />
        </TabsContent>
        <TabsContent value="observables" className="mt-4">
          <ObservablesTab inv={inv} />
        </TabsContent>
        <TabsContent value="chronologie" className="mt-4">
          <TimelineTab inv={inv} />
        </TabsContent>
        <TabsContent value="attack" className="mt-4">
          <AttackTab inv={inv} />
        </TabsContent>
        <TabsContent value="rapport" className="mt-4">
          <ReportTab inv={inv} />
        </TabsContent>
        <TabsContent value="tracabilite" className="mt-4">
          <TraceTab inv={inv} />
        </TabsContent>
      </Tabs>
    </div>
    </EvidenceScope>
  );
}

function BackLink() {
  return (
    <Link to="/investigations" className="no-print inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
      <ArrowLeft className="size-3" /> Investigations
    </Link>
  );
}

function StreamIndicator({ stream }: { stream: StreamState }) {
  if (stream.transport === "off") return null;
  const label = "Suivi en direct (toutes les 2 s)";
  return (
    <span className="inline-flex items-center gap-1.5 rounded border border-agent/40 bg-agent/10 px-2 py-0.5 text-[11px] text-agent-fg" title={stream.last ? `Dernier événement : ${stream.last.type}` : undefined}>
      <Radio className={cn("size-3", "animate-pulse")} />
      {label} · {stream.events} évén.
    </span>
  );
}

function Header({ inv, stream, active }: { inv: Investigation; stream: StreamState; active: boolean }) {
  const { session } = useSettings();
  const stop = useStop(inv.id);
  const [confirm, setConfirm] = useState(false);
  return (
    <div className="no-print space-y-2">
      <BackLink />
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="font-mono text-xl font-semibold">{inv.id}</h1>
            <StatusBadge status={inv.status} />
            {inv.queued ? <span className="text-xs text-muted-foreground">(en file d'attente)</span> : null}
            <VerdictBadge verdict={inv.verdict} />
            <AutonomyBadge level={inv.autonomy_level} />
            <StreamIndicator stream={stream} />
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
            <LevelBadge level={inv.alert.rule_level} />
            <span className="text-foreground">{inv.alert.description}</span>
            <span>·</span>
            <span className="font-mono text-xs">
              {inv.alert.id} · {inv.alert.host} ({inv.alert.agent_ip}) · règle {inv.alert.wazuh_rule_id || "manuelle"}
            </span>
          </div>
          <div className="mt-1 text-xs text-muted-foreground">
            Analyste : {inv.analyst} · début {fmtDateTime(inv.started_at)}
            {inv.ended_at ? ` · fin ${fmtDateTime(inv.ended_at)}` : ""} · maximum de la politique <span className="font-mono">{inv.max_autonomy_level}</span>
            {inv.stop_reason ? <span className="text-collecte-fg"> · {inv.stop_reason}</span> : null}
            {inv.scenario ? <span> · scénario {inv.scenario}</span> : null}
            {inv.autonomy_notes.map((n) => (
              <span key={n} className="block text-collecte-fg">{n}</span>
            ))}
          </div>
        </div>
        {active && canAct(session) ? (
          <Button variant="destructive" size="sm" onClick={() => setConfirm(true)} disabled={stop.isPending}>
            <Octagon /> Arrêter l'enquête
          </Button>
        ) : null}
      </div>
      <MotifDialog
        open={confirm}
        onOpenChange={setConfirm}
        title={`Arrêter l'investigation ${inv.id} ?`}
        description="L'agent cesse d'appeler des outils et conclut avec les preuves déjà collectées (rapport partiel). Les demandes de validation en attente sont refusées. L'arrêt, votre identité et le motif sont journalisés."
        label="Motif de l'arrêt"
        placeholder="Ex. : alerte déjà traitée par l'équipe réseau."
        confirmLabel="Arrêter l'enquête"
        destructive
        pending={stop.isPending}
        onConfirm={(motif) => stop.mutate(motif, { onSuccess: () => setConfirm(false) })}
      />
    </div>
  );
}
