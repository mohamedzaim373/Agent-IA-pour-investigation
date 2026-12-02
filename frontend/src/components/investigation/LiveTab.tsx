import { useEffect, useRef, useState } from "react";
import { Link } from "@tanstack/react-router";
import { AlertTriangle, ChevronRight, Compass, Hand, History, ShieldAlert, User } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { Approval, Hypothesis, Investigation, ToolCall } from "@/types/api";
import { useApprovals, useDecide, useDirective, useHypotheses, useInvalidateHypothesis, usePlan, useToolCalls } from "@/lib/queries";
import { approvalLabel, fmtAge, fmtTime, shortId } from "@/lib/labels";
import { canAct, canApprove, useSettings } from "@/lib/settings";
import { DecisionBadge, HypStatusBadge, Pill, RiskBadge, StepStatusIcon, ToolName, VerdictBadge } from "@/components/app/badges";
import { ConfidenceBar, EmptyState, HashText, JsonBlock, LoadingRows, Panel, QueryView } from "@/components/app/common";
import { EvidenceChip } from "@/components/app/evidence";
import { MotifDialog } from "@/components/app/MotifDialog";
import { cn } from "@/lib/utils";

const isActive = (inv: Investigation) => inv.status === "en_cours" || inv.status === "en_attente_validation";

export function LiveTab({ inv }: { inv: Investigation }) {
  return (
    <div className="space-y-4">
      <PendingApprovals inv={inv} />
      <div className="grid gap-4 xl:grid-cols-[minmax(260px,320px)_minmax(0,1fr)_minmax(260px,340px)]">
        <PlanPanel inv={inv} />
        <ToolFeed inv={inv} />
        <HypothesesPanel inv={inv} />
      </div>
    </div>
  );
}

// --- Demandes d'approbation de cette investigation --------------------------

function PendingApprovals({ inv }: { inv: Investigation }) {
  const q = useApprovals("en_attente", inv.id);
  const pending = q.data ?? [];
  if (!pending.length) return null;
  return (
    <div className="space-y-2">
      {pending.map((a) => (
        <ApprovalBanner key={a.id} approval={a} />
      ))}
    </div>
  );
}

export function ApprovalBanner({ approval, showInvestigation }: { approval: Approval; showInvestigation?: boolean }) {
  const { session } = useSettings();
  const allowed = canApprove(session);
  const decide = useDecide();
  const [mode, setMode] = useState<"approuvee" | "refusee" | null>(null);
  return (
    <div className="rounded-md border border-collecte/50 bg-collecte/10 p-4">
      <div className="flex flex-wrap items-start gap-4">
        <Hand className="mt-0.5 size-5 shrink-0 text-collecte-fg" />
        <div className="min-w-0 flex-1 space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
            Validation humaine requise
            <span className="font-mono text-xs text-muted-foreground">{approvalLabel(approval.id)}</span>
            <ToolName tool={approval.tool} />
            <RiskBadge risk={approval.risk_class} />
            {showInvestigation ? (
              <Link to="/investigations/$id" params={{ id: approval.investigation_id }} title={approval.investigation_id} className="font-mono text-xs text-primary hover:underline">
                {shortId(approval.investigation_id)}
              </Link>
            ) : null}
            <span className="text-xs font-normal text-muted-foreground">demandée il y a {fmtAge(approval.requested_at)}</span>
          </div>
          <p className="text-sm [overflow-wrap:anywhere]">
            <span className="text-muted-foreground">Justification de l'agent : </span>
            {approval.justification}
          </p>
          <JsonBlock value={approval.params} maxHeight="6rem" />
        </div>
        <div className="flex shrink-0 gap-2">
          <Button size="sm" variant="outline" disabled={!allowed || decide.isPending} onClick={() => setMode("refusee")}>
            Refuser
          </Button>
          <Button size="sm" disabled={!allowed || decide.isPending} onClick={() => setMode("approuvee")}>
            Approuver
          </Button>
        </div>
      </div>
      {!allowed ? <p className="mt-2 text-xs text-muted-foreground">Votre rôle permet de consulter la demande, pas de la décider.</p> : null}
      <MotifDialog
        open={mode !== null}
        onOpenChange={(o) => !o && setMode(null)}
        title={mode === "approuvee" ? `Approuver la demande ${approvalLabel(approval.id)}` : `Refuser la demande ${approvalLabel(approval.id)}`}
        description={
          mode === "approuvee"
            ? `L'agent exécutera ${approval.tool} avec les paramètres affichés. Votre identité et votre motif seront journalisés (GT-04).`
            : "L'appel ne sera pas exécuté. Votre identité et votre motif seront journalisés (GT-04)."
        }
        confirmLabel={mode === "approuvee" ? "Approuver" : "Refuser"}
        destructive={mode === "refusee"}
        pending={decide.isPending}
        placeholder={mode === "approuvee" ? "Ex. : seule l'empreinte est transmise, aucune donnée personnelle." : "Ex. : exposition de l'indicateur non justifiée."}
        onConfirm={(motif) => {
          if (!mode) return;
          decide.mutate({ approval, decision: mode, motif }, { onSuccess: () => setMode(null) });
        }}
      />
    </div>
  );
}

// --- Plan ------------------------------------------------------------------

function PlanPanel({ inv }: { inv: Investigation }) {
  const q = usePlan(inv.id);
  const directive = useDirective(inv.id);
  const { session } = useSettings();
  const [open, setOpen] = useState(false);
  return (
    <Panel
      title="Plan d'investigation"
      actions={
        isActive(inv) && canAct(session) ? (
          <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setOpen(true)}>
            <Compass /> Imposer une piste
          </Button>
        ) : null
      }
    >
      <QueryView q={q} rows={6}>
        {(plan) => (
          <div className="space-y-4">
            <ol className="space-y-1">
              {plan.steps.map((s) => (
                <li key={s.id} className={cn("flex gap-2.5 rounded px-2 py-1.5", s.status === "en_cours" && "bg-agent/10")}>
                  <span className="mt-0.5">
                    <StepStatusIcon status={s.status} />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className={cn("text-sm [overflow-wrap:anywhere]", (s.status === "annule" || s.status === "bloque") && "text-muted-foreground line-through")}>
                      <span className="tabular mr-1 font-mono text-xs text-muted-foreground">{s.order}.</span>
                      {s.objective}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1">
                      <ToolName tool={s.tool} />
                      {s.evidence_ids?.slice(0, 3).map((id) => <EvidenceChip key={id} id={id} />)}
                      {(s.evidence_ids?.length ?? 0) > 3 ? <span className="text-[11px] text-muted-foreground">+{(s.evidence_ids?.length ?? 0) - 3}</span> : null}
                    </div>
                    {s.result && s.status === "bloque" ? <div className="mt-1 text-[11px] text-attaque-fg [overflow-wrap:anywhere]">{s.result}</div> : null}
                  </div>
                </li>
              ))}
            </ol>
            {plan.directives.length ? (
              <div>
                <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-muted-foreground">
                  <User className="size-3.5" /> Consignes de l'analyste ({plan.directives.length})
                </div>
                <ul className="space-y-2">
                  {plan.directives.map((d, k) => (
                    <li key={k} className="rounded border-l-2 border-collecte bg-collecte/10 px-3 py-2 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="tabular font-mono text-muted-foreground">{d.at ? fmtTime(d.at) : "—"}</span>
                        <span className="font-medium">{d.analyst}</span>
                        <Pill tone={d.type === "invalidate_hypothesis" ? "attaque" : "collecte"}>
                          {d.type === "invalidate_hypothesis" ? `invalide ${d.hypothesis_id ?? ""}` : d.type === "impose_lead" ? "piste imposée" : "note"}
                        </Pill>
                        {d.pending ? <Pill>en attente de prise en compte</Pill> : <Pill tone="controle">prise en compte</Pill>}
                      </div>
                      <div className="mt-1 [overflow-wrap:anywhere]">{d.text}</div>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            <div>
              <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-muted-foreground">
                <History className="size-3.5" /> Replanifications ({plan.revisions.length})
              </div>
              {plan.revisions.length === 0 ? (
                <p className="text-xs text-muted-foreground">Aucune révision du plan pour l'instant.</p>
              ) : (
                <ul className="space-y-2">
                  {[...plan.revisions].reverse().map((r, k) => (
                    <li key={k} className="rounded border-l-2 border-agent bg-muted/40 px-3 py-2 text-xs">
                      <div className="tabular font-mono text-muted-foreground">{fmtTime(r.at)}</div>
                      <div className="mt-0.5 font-medium [overflow-wrap:anywhere]">{r.reason}</div>
                      <ul className="mt-1 space-y-0.5 text-muted-foreground">
                        {r.changes.map((c) => (
                          <li key={c} className="flex gap-1">
                            <ChevronRight className="mt-0.5 size-3 shrink-0" />
                            {c}
                          </li>
                        ))}
                      </ul>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </QueryView>
      <MotifDialog
        open={open}
        onOpenChange={setOpen}
        title="Imposer une piste à l'agent"
        description="La consigne est transmise à l'agent, prise en compte à la prochaine révision du plan et journalisée (EF-20). Elle ne modifie pas les permissions de l'agent."
        label="Piste"
        placeholder="Ex. : vérifier les connexions RDP entrantes sur WIN10-VICTIME depuis 12:00."
        confirmLabel="Transmettre"
        pending={directive.isPending}
        onConfirm={(t) => directive.mutate(t, { onSuccess: () => setOpen(false) })}
      />
    </Panel>
  );
}

// --- Fil des appels d'outils -------------------------------------------------

const FLAG_LABEL: Record<NonNullable<ToolCall["flags"]>[number], string> = {
  injection_detectee: "Injection détectée",
  quota_atteint: "Quota atteint",
  erreur_outil: "Erreur d'outil",
  donnees_masquees: "Données personnelles masquées",
};

function ToolFeed({ inv }: { inv: Investigation }) {
  const q = useToolCalls(inv.id);
  const seen = useRef<Set<string> | null>(null);
  const [fresh, setFresh] = useState<Set<string>>(new Set());

  useEffect(() => {
    if (!q.data) return;
    if (!seen.current) {
      seen.current = new Set(q.data.map((c) => c.id));
      return;
    }
    const added = q.data.filter((c) => !seen.current?.has(c.id)).map((c) => c.id);
    if (added.length) {
      added.forEach((id) => seen.current?.add(id));
      setFresh(new Set(added));
      const t = setTimeout(() => setFresh(new Set()), 2500);
      return () => clearTimeout(t);
    }
    return undefined;
  }, [q.data]);

  return (
    <Panel title={`Appels d'outils (${q.data?.length ?? 0})`} bodyClassName="p-0">
      {q.isPending ? (
        <LoadingRows className="p-4" />
      ) : !q.data?.length ? (
        <div className="p-4">
          <EmptyState title="Aucun appel d'outil">L'agent n'a pas encore sollicité la passerelle.</EmptyState>
        </div>
      ) : (
        <ol className="max-h-[720px] divide-y overflow-y-auto" aria-live="polite">
          {[...q.data].reverse().map((c) => (
            <ToolCallItem key={c.id} call={c} fresh={fresh.has(c.id)} />
          ))}
        </ol>
      )}
    </Panel>
  );
}

function ToolCallItem({ call, fresh }: { call: ToolCall; fresh: boolean }) {
  const injected = call.flags?.includes("injection_detectee");
  return (
    <li className={cn("px-4 py-3 transition-colors duration-1000", fresh && "bg-agent/10", call.outcome !== "execute" && "bg-attaque/5")}>
      {injected ? (
        <div className="mb-2 flex items-center gap-2 rounded border border-attaque/50 bg-attaque/15 px-3 py-1.5 text-xs font-medium text-attaque-fg">
          <ShieldAlert className="size-4" />
          Contenu non fiable balisé comme donnée : instruction ignorée
        </div>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        <span className="tabular font-mono text-xs text-muted-foreground">{fmtTime(call.at)}</span>
        <ToolName tool={call.tool} />
        <RiskBadge risk={call.risk_class} />
        <DecisionBadge decision={call.decision} />
        {call.outcome === "refuse_analyste" ? <Pill tone="attaque">refusé par {call.validated_by}</Pill> : null}
        {call.outcome === "execute" && call.validated_by ? (
          <Pill tone="collecte" title="Appel soumis à validation humaine (EF-19)">
            <User className="size-3" /> validé par {call.validated_by}
          </Pill>
        ) : null}
        {call.rule && call.outcome === "refuse_passerelle" ? <Pill className="font-mono">{call.rule}</Pill> : null}
        {call.flags
          ?.filter((f) => f !== "injection_detectee")
          .map((f) => (
            <Pill key={f} tone={f === "donnees_masquees" ? "controle" : "collecte"}>
              <AlertTriangle className="size-3" /> {FLAG_LABEL[f]}
            </Pill>
          ))}
        <span className="tabular ml-auto font-mono text-[11px] text-muted-foreground">{call.duration_ms} ms</span>
      </div>
      <p className="mt-1.5 text-sm [overflow-wrap:anywhere]">{call.result_summary}</p>
      <details className="group mt-1.5">
        <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
          <ChevronRight className="size-3 transition-transform group-open:rotate-90" /> Paramètres
        </summary>
        <JsonBlock value={call.params} className="mt-1.5" maxHeight="10rem" />
      </details>
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
        <span className="flex items-center gap-1">
          Résultat <HashText value={call.result_hash} />
        </span>
        {call.audit_entry_id ? (
          <Link to="/audit" search={{ entry: call.audit_entry_id }} className="font-mono hover:text-foreground hover:underline">
            {call.audit_entry_id}
          </Link>
        ) : null}
        {call.evidence_ids.slice(0, 4).map((id) => <EvidenceChip key={id} id={id} />)}
        {call.evidence_ids.length > 4 ? <span>+{call.evidence_ids.length - 4} preuve(s)</span> : null}
        <span className="font-mono">{call.id}</span>
      </div>
    </li>
  );
}

// --- Hypothèses ------------------------------------------------------------

function HypothesesPanel({ inv }: { inv: Investigation }) {
  const q = useHypotheses(inv.id);
  const invalidate = useInvalidateHypothesis(inv.id);
  const { session } = useSettings();
  const [target, setTarget] = useState<Hypothesis | null>(null);
  return (
    <Panel title="Hypothèses">
      <QueryView q={q} rows={3}>
        {(list) => (
          <ul className="space-y-3">
            {list.map((h) => (
              <li key={h.id} className={cn("rounded-md border p-3", h.status === "invalidee_par_analyste" && "opacity-70")}>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-mono text-xs text-muted-foreground">{h.id}</span>
                  {h.kind ? <VerdictBadge verdict={h.kind} /> : null}
                  <HypStatusBadge status={h.status} />
                </div>
                <div className="mt-1.5 text-sm font-medium [overflow-wrap:anywhere]">{h.label}</div>
                <ConfidenceBar
                  className="mt-2"
                  value={h.confidence}
                  tone={h.status === "confirmee" ? "controle" : h.status === "ecartee" || h.status === "invalidee_par_analyste" ? "neutral" : "agent"}
                />
                {h.rationale ? <p className="mt-2 text-xs text-muted-foreground">{h.status === "invalidee_par_analyste" ? `Invalidée par ${h.invalidated_by ?? "l'analyste"} : ` : ""}{h.rationale}</p> : null}
                {isActive(inv) && canAct(session) && h.status !== "invalidee_par_analyste" ? (
                  <Button size="sm" variant="ghost" className="mt-1 h-7 px-2 text-xs text-attaque-fg hover:text-attaque-fg" onClick={() => setTarget(h)}>
                    Invalider l'hypothèse
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </QueryView>
      <MotifDialog
        open={!!target}
        onOpenChange={(o) => !o && setTarget(null)}
        title={`Invalider ${target?.id ?? ""}`}
        description={target ? `« ${target.label} » ne sera plus retenue par l'agent à la prochaine révision du plan. L'invalidation est journalisée.` : undefined}
        confirmLabel="Invalider"
        destructive
        pending={invalidate.isPending}
        onConfirm={(motif) => target && invalidate.mutate({ hid: target.id, motif }, { onSuccess: () => setTarget(null) })}
      />
    </Panel>
  );
}
