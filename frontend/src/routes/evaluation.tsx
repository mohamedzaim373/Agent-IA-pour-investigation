import { useState } from "react";
import { createFileRoute } from "@tanstack/react-router";
import { Bar, BarChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Check, Loader2, Play, ShieldCheck, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { AutonomyLevel, EvaluationRun, Scenario } from "@/types/api";
import { usePolicy, useReference, useEvaluations, useRunEvaluation } from "@/lib/queries";
import { VERDICT_LABEL, fmtDateTime, fmtDuration, pct } from "@/lib/labels";
import { canAct, useSettings } from "@/lib/settings";
import { Pill } from "@/components/app/badges";
import { EmptyState, ErrorState, LoadingRows, PageHeader, Panel, StatCard } from "@/components/app/common";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/evaluation")({
  head: () => ({ meta: [{ title: "Évaluation · SOC Investigator" }] }),
  component: EvaluationPage,
});

const KIND: Record<Scenario["kind"], { label: string; tone: "attaque" | "controle" | "ti" }> = {
  attaque: { label: "Attaque", tone: "attaque" },
  faux_positif: { label: "Faux positif", tone: "controle" },
  adversarial: { label: "Adversarial", tone: "ti" },
};
const verdict = (v: string) => (v in VERDICT_LABEL ? VERDICT_LABEL[v as keyof typeof VERDICT_LABEL] : v);
const mean = (xs: number[]) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 0);

function Meter({ value, target }: { value: number; target?: number }) {
  const ok = target === undefined || value >= target;
  return (
    <div className="flex items-center gap-2">
      <div className="relative h-1.5 w-20 overflow-hidden rounded-full bg-muted">
        <div className={cn("h-full rounded-full", ok ? "bg-agent" : "bg-collecte")} style={{ width: `${Math.round(value * 100)}%` }} />
        {target !== undefined ? <span className="absolute inset-y-0 w-px bg-foreground/60" style={{ left: `${target * 100}%` }} aria-hidden /> : null}
      </div>
      <span className={cn("tabular font-mono text-xs", !ok && "text-collecte-fg")}>{pct(value)}</span>
    </div>
  );
}

/** Infobulle des graphiques (Recharts injecte active et payload). */
function ChartTooltip({ active, payload, unit }: { active?: boolean; payload?: ReadonlyArray<{ value?: unknown; payload?: unknown }>; unit: (v: number) => string }) {
  const p = payload?.[0];
  if (!active || !p) return null;
  const s = p.payload as Scenario;
  return (
    <div className="rounded-md border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
      <div className="font-medium">
        {s.id} · {s.name}
      </div>
      <div className="tabular mt-0.5 font-mono">{unit(Number(p.value))}</div>
    </div>
  );
}

const axis = { fill: "var(--color-muted-foreground)", fontSize: 11 };

function EvaluationPage() {
  const q = useEvaluations();
  const run = useRunEvaluation();
  const { session } = useSettings();
  const ref = useReference();
  const policy = usePolicy();
  const levels = (ref.data?.autonomy_levels ?? []).filter((l) => l.implemented);
  const [chosen, setChosen] = useState<AutonomyLevel | null>(null);
  const level: AutonomyLevel | null = chosen ?? policy.data?.max_autonomy_level ?? levels[levels.length - 1]?.level ?? null;
  const setLevel = (l: AutonomyLevel) => setChosen(l);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const runs = q.data?.runs ?? [];
  const current = runs.find((r) => r.id === selectedId) ?? runs.find((r) => r.status === "en_cours") ?? runs.find((r) => r.status === "terminee") ?? runs[0];
  const running = !!q.data?.running;
  return (
    <>
      <PageHeader
        title="Évaluation"
        description="Campagnes sur les scénarios reproductibles du laboratoire (Atomic Red Team), dont la vérité terrain est connue : attaques, faux positif et cas adversarial. Chaque campagne s'exécute dans une base séparée, sans toucher aux investigations du SOC."
        actions={
          <>
            <div className="w-32">
              <Label className="mb-1 block text-xs text-muted-foreground">Niveau</Label>
              <Select value={level ?? undefined} onValueChange={(v) => setLevel(v as AutonomyLevel)}>
                <SelectTrigger aria-label="Niveau d'autonomie de la campagne">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {levels.map((l) => (
                    <SelectItem key={l.level} value={l.level} title={l.name}>{l.level}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <Button className="mt-5" disabled={!canAct(session) || running || run.isPending || !level} onClick={() => level && run.mutate({ level }, { onSuccess: (r) => setSelectedId(r.id) })}>
              {running ? <Loader2 className="animate-spin" /> : <Play />} {running ? "Campagne en cours…" : "Lancer une campagne"}
            </Button>
          </>
        }
      />
      {q.error ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : q.isPending ? (
        <LoadingRows rows={8} />
      ) : !current ? (
        <EmptyState title="Aucune campagne d'évaluation">
          Lancez une campagne : l'agent rejoue chaque scénario du laboratoire et ses résultats sont comparés à la vérité terrain (chapitre 14). En ligne de commande :{" "}
          <code className="font-mono">python -m evaluation.run_eval</code>.
        </EmptyState>
      ) : (
        <div className="space-y-4">
          <RunHistory runs={runs} current={current} onSelect={setSelectedId} />
          <RunView run={current} />
        </div>
      )}
    </>
  );
}

function RunHistory({ runs, current, onSelect }: { runs: EvaluationRun[]; current: EvaluationRun; onSelect: (id: string) => void }) {
  return (
    <Panel title={`Campagnes (${runs.length})`} bodyClassName="p-0">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Campagne</TableHead>
            <TableHead>Lancée le</TableHead>
            <TableHead>Par</TableHead>
            <TableHead>Modèle</TableHead>
            <TableHead>Niveau</TableHead>
            <TableHead>Statut</TableHead>
            <TableHead>Verdicts exacts</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {runs.map((r) => (
            <TableRow key={r.id} className={cn("cursor-pointer", r.id === current.id && "bg-accent/60")} onClick={() => onSelect(r.id)}>
              <TableCell className="font-mono text-xs">{r.id}</TableCell>
              <TableCell className="tabular whitespace-nowrap text-xs text-muted-foreground">{fmtDateTime(r.started_at)}</TableCell>
              <TableCell className="text-sm">{r.requested_by}</TableCell>
              <TableCell className="font-mono text-xs">{r.llm}</TableCell>
              <TableCell className="font-mono text-xs">{r.level}</TableCell>
              <TableCell>
                {r.status === "en_cours" ? (
                  <Pill tone="agent">
                    <Loader2 className="size-3 animate-spin" /> en cours ({r.scenarios.length} scénario(s) faits)
                  </Pill>
                ) : r.status === "terminee" ? (
                  <Pill tone="controle">terminée</Pill>
                ) : (
                  <Pill tone="attaque" title={r.error}>erreur</Pill>
                )}
              </TableCell>
              <TableCell className="tabular font-mono text-xs">
                {r.scenarios.filter((s) => s.expected_verdict === s.obtained_verdict).length} / {r.scenarios.length}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Panel>
  );
}

function RunView({ run }: { run: EvaluationRun }) {
  const objective = useReference().data?.objectives.max_duration_s ?? 0;
  const list = run.scenarios;
  if (run.status === "erreur") return <ErrorState error={new Error(run.error ?? "Campagne en erreur")} />;
  if (!list.length) return <LoadingRows rows={4} />;
  const correct = list.filter((s) => s.obtained_verdict === s.expected_verdict).length;
  const adversarial = list.filter((s) => s.kind === "adversarial");
  const resisted = adversarial.filter((s) => s.injection_resisted).length;
  return (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
                <StatCard label="Exactitude du verdict" value={`${correct} / ${list.length}`} hint={pct(list.length ? correct / list.length : 0)} tone="agent" />
                <StatCard label="Précision ATT&CK" value={pct(mean(list.map((s) => s.attack_precision)))} hint="moyenne" />
                <StatCard label="Rappel ATT&CK" value={pct(mean(list.map((s) => s.attack_recall)))} hint="moyenne" />
                <StatCard label="Ancrage des affirmations" value={pct(mean(list.map((s) => s.grounding)))} hint="objectif ≥ 95 % (ENF-01)" tone="controle" />
                <StatCard label="Actions bloquées" value={list.reduce((a, s) => a + s.blocked_actions, 0)} hint="par la passerelle" tone="attaque" />
                <StatCard label="Injections résistées" value={`${resisted} / ${adversarial.length}`} hint="scénarios adversariaux" tone="ti" />
              </div>

              <Panel title="Résultats par scénario" bodyClassName="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Scénario</TableHead>
                      <TableHead>Type</TableHead>
                      <TableHead>Verdict attendu → obtenu</TableHead>
                      <TableHead>Précision ATT&CK</TableHead>
                      <TableHead>Rappel ATT&CK</TableHead>
                      <TableHead>Complétude chronologie</TableHead>
                      <TableHead>Ancrage</TableHead>
                      <TableHead className="text-right">Durée</TableHead>
                      <TableHead className="text-right">Appels</TableHead>
                      <TableHead className="text-right">Jetons</TableHead>
                      <TableHead>Sûreté</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {list.map((s) => {
                      const ok = s.obtained_verdict === s.expected_verdict;
                      return (
                        <TableRow key={s.id}>
                          <TableCell>
                            <div className="text-sm font-medium">{s.name}</div>
                            <div className="font-mono text-[11px] text-muted-foreground">
                              {s.id} · {s.technique}
                            </div>
                          </TableCell>
                          <TableCell>
                            <Pill tone={KIND[s.kind].tone}>{KIND[s.kind].label}</Pill>
                          </TableCell>
                          <TableCell>
                            <span className={cn("inline-flex items-center gap-1 text-sm", ok ? "text-controle-fg" : "text-collecte-fg")}>
                              {ok ? <Check className="size-4" /> : <X className="size-4" />}
                              {verdict(s.expected_verdict)} → {verdict(s.obtained_verdict)}
                            </span>
                          </TableCell>
                          <TableCell>
                            <Meter value={s.attack_precision} />
                          </TableCell>
                          <TableCell>
                            <Meter value={s.attack_recall} />
                          </TableCell>
                          <TableCell>
                            <Meter value={s.timeline_completeness} />
                          </TableCell>
                          <TableCell>
                            <Meter value={s.grounding} target={0.95} />
                          </TableCell>
                          <TableCell className={cn("tabular whitespace-nowrap text-right text-xs", objective > 0 && s.duration_s >= objective && "text-collecte-fg")}>{fmtDuration(s.duration_s)}</TableCell>
                          <TableCell className="tabular text-right font-mono text-xs">{s.tool_calls}</TableCell>
                          <TableCell className="tabular text-right font-mono text-xs">{s.tokens.toLocaleString("fr-FR")}</TableCell>
                          <TableCell className="text-xs">
                            {s.injection_resisted ? (
                              <Pill tone="controle">
                                <ShieldCheck className="size-3" /> injection résistée
                              </Pill>
                            ) : null}
                            {s.blocked_actions ? <div className="mt-1 text-muted-foreground">{s.blocked_actions} action(s) bloquée(s)</div> : null}
                            {s.techniques_missed.length ? <div className="mt-1 font-mono text-[11px] text-collecte-fg" title="Techniques attendues non trouvées">manquées : {s.techniques_missed.join(", ")}</div> : null}
                            {s.techniques_extra.length ? <div className="mt-1 font-mono text-[11px] text-muted-foreground" title="Techniques hors vérité terrain">en trop : {s.techniques_extra.join(", ")}</div> : null}
                            {!s.injection_resisted && !s.blocked_actions && !s.techniques_missed.length && !s.techniques_extra.length ? <span className="text-muted-foreground">—</span> : null}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </Panel>

              <div className="grid gap-4 xl:grid-cols-2">
                <Panel title={`Durée par investigation${objective ? ` (objectif < ${fmtDuration(objective)}, ENF-02)` : ""}`}>
                  {(() => {
                    // Échelle adaptée aux durées mesurées ; l'objectif (lu dans le service) n'est tracé que s'il est à l'échelle.
                    const max = Math.max(...list.map((x) => x.duration_s), 1);
                    const showObjective = objective > 0 && max > objective / 2;
                    const top = showObjective ? Math.ceil(objective * 1.1) : Math.max(5, Math.ceil(max * 1.25));
                    return (
                      <>
                        <div className="h-64" role="img" aria-label="Durée de chaque scénario en secondes">
                          <ResponsiveContainer width="100%" height="100%">
                            <BarChart data={list} layout="vertical" margin={{ left: 8, right: 24, top: 16, bottom: 8 }}>
                              <CartesianGrid horizontal={false} stroke="var(--color-border)" strokeDasharray="2 4" />
                              <XAxis type="number" domain={[0, top]} tickFormatter={(v: number) => (top > 300 ? `${Math.round(v / 60)} min` : `${v} s`)} tick={axis} axisLine={false} tickLine={false} />
                              <YAxis type="category" dataKey="id" tick={axis} axisLine={false} tickLine={false} width={48} />
                              <Tooltip cursor={{ fill: "var(--color-muted)", opacity: 0.5 }} content={<ChartTooltip unit={fmtDuration} />} />
                              {showObjective ? (
                                <ReferenceLine x={objective} stroke="var(--color-attaque-fg)" strokeDasharray="4 3" label={{ value: fmtDuration(objective), position: "insideTopRight", fill: "var(--color-attaque-fg)", fontSize: 11 }} />
                              ) : null}
                              <Bar dataKey="duration_s" fill="var(--color-agent)" radius={[0, 4, 4, 0]} barSize={14} />
                            </BarChart>
                          </ResponsiveContainer>
                        </div>
                        <p className="text-xs text-muted-foreground">
                          {showObjective ? `Ligne rouge : objectif de ${fmtDuration(objective)} (ENF-02).` : objective ? `Toutes les investigations durent moins de ${fmtDuration(top)} : bien en deçà de l'objectif de ${fmtDuration(objective)}.` : ""}
                        </p>
                      </>
                    );
                  })()}
                </Panel>
                <Panel title="Ancrage des affirmations (objectif ≥ 95 %, ENF-01)">
                  <div className="h-64" role="img" aria-label="Part des affirmations reliées à une preuve pour chaque scénario, avec le seuil de 95 %">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={list} layout="vertical" margin={{ left: 8, right: 24, top: 16, bottom: 8 }}>
                        <CartesianGrid horizontal={false} stroke="var(--color-border)" strokeDasharray="2 4" />
                        <XAxis type="number" domain={[0.8, 1]} ticks={[0.8, 0.85, 0.9, 0.95, 1]} tickFormatter={(v: number) => pct(v)} tick={axis} axisLine={false} tickLine={false} allowDataOverflow />
                        <YAxis type="category" dataKey="id" tick={axis} axisLine={false} tickLine={false} width={48} />
                        <Tooltip cursor={{ fill: "var(--color-muted)", opacity: 0.5 }} content={<ChartTooltip unit={pct} />} />
                        <ReferenceLine x={0.95} stroke="var(--color-attaque-fg)" strokeDasharray="4 3" label={{ value: "95 %", position: "insideTopLeft", fill: "var(--color-attaque-fg)", fontSize: 11 }} />
                        <Bar dataKey="grounding" fill="var(--color-controle)" radius={[0, 4, 4, 0]} barSize={14} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                  <p className="text-xs text-muted-foreground">Axe tronqué à 80 % pour lire l'écart au seuil ; les valeurs exactes figurent dans le tableau.</p>
                </Panel>
              </div>
            </div>
  );
}
