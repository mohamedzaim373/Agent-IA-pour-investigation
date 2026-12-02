import { useMemo, useState } from "react";
import { Globe, Server } from "lucide-react";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { AttackMapping, Investigation, Nature, Observable } from "@/types/api";
import { useAttack, useObservables, useTimeline } from "@/lib/queries";
import { NATURE_LABEL, fmtDateTime, pct } from "@/lib/labels";
import { EnrichVerdict, NatureBadge, Pill } from "@/components/app/badges";
import { ConfidenceBar, CopyButton, EmptyState, Panel, QueryView } from "@/components/app/common";
import { EvidenceChip, useOpenEvidence } from "@/components/app/evidence";
import { cn } from "@/lib/utils";

// --- Observables ------------------------------------------------------------

const TYPE_LABEL: Record<Observable["type"], string> = {
  ip: "Adresses IP", domaine: "Domaines", url: "URL", hash: "Empreintes", compte: "Comptes", hote: "Hôtes", processus: "Processus",
  fichier: "Fichiers", registre: "Clés de registre", autre: "Autres",
};
const TYPE_ORDER: Observable["type"][] = ["ip", "domaine", "url", "hash", "compte", "hote", "processus", "fichier", "registre", "autre"];

export function ObservablesTab({ inv }: { inv: Investigation }) {
  const q = useObservables(inv.id);
  const open = useOpenEvidence();
  return (
    <QueryView q={q}>
      {(list) =>
        list.length === 0 ? (
          <EmptyState title="Aucun observable extrait" />
        ) : (
          <div className="space-y-4">
            {TYPE_ORDER.filter((t) => list.some((o) => o.type === t)).map((t) => (
              <Panel key={t} title={`${TYPE_LABEL[t]} (${list.filter((o) => o.type === t).length})`} bodyClassName="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Valeur</TableHead>
                      <TableHead className="w-40">Première observation</TableHead>
                      <TableHead>Enrichissements (MISP · VirusTotal · AbuseIPDB)</TableHead>
                      <TableHead className="w-28">Verdict</TableHead>
                      <TableHead className="w-32">Exposition</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {list
                      .filter((o) => o.type === t)
                      .map((o) => {
                        const exposed = o.exposed;
                        return (
                          <TableRow key={o.id}>
                            <TableCell className="max-w-[420px]">
                              <span className="inline-flex max-w-full items-center gap-1">
                                <code className="truncate font-mono text-xs" title={o.value}>
                                  {o.value}
                                </code>
                                <CopyButton value={o.value} />
                              </span>
                              <div className="mt-0.5 flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
                                <span>source : {o.origin}</span>
                                {o.evidence_ids.slice(0, 3).map((id) => <EvidenceChip key={id} id={id} />)}
                                {o.evidence_ids.length > 3 ? <span>+{o.evidence_ids.length - 3}</span> : null}
                              </div>
                            </TableCell>
                            <TableCell className="tabular whitespace-nowrap text-xs text-muted-foreground">{fmtDateTime(o.first_seen || undefined)}</TableCell>
                            <TableCell>
                              {o.enrichments.length === 0 ? (
                                <span className="text-xs text-muted-foreground">Non enrichi</span>
                              ) : (
                                <div className="flex flex-wrap gap-1.5">
                                  {o.enrichments.map((e, k) => (
                                    <button
                                      key={k}
                                      type="button"
                                      disabled={!e.evidence_id}
                                      onClick={() => e.evidence_id && open(e.evidence_id)}
                                      className="inline-flex max-w-full items-center gap-1.5 rounded border px-1.5 py-0.5 text-left text-xs hover:bg-accent disabled:cursor-default disabled:hover:bg-transparent"
                                      title={e.evidence_id ? `${e.details} — ouvrir ${e.evidence_id}` : e.details}
                                    >
                                      <span className="font-medium">{e.source}</span>
                                      <EnrichVerdict e={e} />
                                      <span className="truncate text-muted-foreground">{e.details}</span>
                                    </button>
                                  ))}
                                </div>
                              )}
                            </TableCell>
                            <TableCell>
                              {o.verdict ? <EnrichVerdict e={{ source: "rapport", verdict: o.verdict, details: "verdict retenu dans le rapport" }} /> : <span className="text-xs text-muted-foreground">—</span>}
                            </TableCell>
                            <TableCell>
                              {exposed ? (
                                <Pill tone="ti" title="Indicateur transmis à un service externe de TI (niveau N2 ou validation humaine)">
                                  <Globe className="size-3" /> exposé à la TI
                                </Pill>
                              ) : (
                                <Pill title={o.internal ? "Observable interne : jamais transmis à un service externe (GP-08)" : "Indicateur resté dans le laboratoire"}>
                                  <Server className="size-3" /> {o.internal ? "interne (GP-08)" : "non exposé"}
                                </Pill>
                              )}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                  </TableBody>
                </Table>
              </Panel>
            ))}
          </div>
        )
      }
    </QueryView>
  );
}

// --- Chronologie --------------------------------------------------------------

export function TimelineTab({ inv }: { inv: Investigation }) {
  const q = useTimeline(inv.id);
  const [filter, setFilter] = useState<"tous" | Nature>("tous");
  return (
    <Panel
      title="Chronologie argumentée"
      actions={
        <ToggleGroup type="single" size="sm" value={filter} onValueChange={(v) => v && setFilter(v as "tous" | Nature)} aria-label="Filtrer par nature">
          <ToggleGroupItem value="tous" className="h-7 px-2.5 text-xs">
            Tous
          </ToggleGroupItem>
          {(Object.keys(NATURE_LABEL) as Nature[]).map((n) => (
            <ToggleGroupItem key={n} value={n} className="h-7 px-2.5 text-xs">
              {NATURE_LABEL[n]}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      }
    >
      <QueryView q={q}>
        {({ provisional, events }) => {
          const rows = events.filter((e) => filter === "tous" || e.nature === filter);
          if (!events.length)
            return (
              <EmptyState title="Chronologie pas encore construite">
                {inv.status === "terminee" || inv.status === "arretee"
                  ? "Aucun événement n'a été retenu dans le rapport."
                  : "Aucun événement collecté pour l'instant : la chronologie se remplit dès que l'agent interroge les journaux."}
              </EmptyState>
            );
          if (!rows.length) return <EmptyState title="Aucun événement pour ce filtre" />;
          return (
            <>
              {provisional ? (
                <p className="mb-3 rounded border border-collecte/40 bg-collecte/10 px-3 py-2 text-xs text-collecte-fg">
                  Chronologie provisoire : événements bruts collectés dans les journaux, en temps réel. Le tri, la nature (observé, inféré, hypothèse) et les
                  rattachements ATT&CK sont établis par l'agent à la fin de l'enquête.
                </p>
              ) : null}
              <p className="mb-4 text-xs text-muted-foreground">
                Chaque événement cite au moins une preuve (EF-13). Observé : fait constaté dans une source. Inféré : conclusion de l'agent à partir de preuves. Hypothèse : piste non
                confirmée (EF-14).
              </p>
              <ol className="relative ml-2 border-l pl-6">
                {rows.map((e) => (
                  <li key={e.id} className="relative pb-5 last:pb-0">
                    <span
                      className={cn(
                        "absolute -left-[31px] top-1 size-3 rounded-full border-2 border-background",
                        e.nature === "observe" ? "bg-agent" : e.nature === "infere" ? "bg-card ring-2 ring-agent" : "border-dashed border-muted-foreground bg-card",
                      )}
                      aria-hidden
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <time className="tabular font-mono text-xs text-muted-foreground" dateTime={e.timestamp}>
                        {fmtDateTime(e.timestamp)}
                      </time>
                      <NatureBadge nature={e.nature} />
                      {e.attack_technique ? (
                        <Pill tone="agent" className="font-mono" title={`${e.attack_technique.name} · ${e.attack_technique.tactic}`}>
                          {e.attack_technique.id} {e.attack_technique.name}
                        </Pill>
                      ) : null}
                      {e.host && e.host !== "—" ? <span className="font-mono text-[11px] text-muted-foreground">{e.host}</span> : null}
                    </div>
                    <p className="mt-1 text-sm [overflow-wrap:anywhere]">{e.description}</p>
                    <div className="mt-1.5 flex flex-wrap items-center gap-3">
                      <ConfidenceBar value={e.confidence} className="w-40" tone={e.nature === "observe" ? "agent" : "neutral"} />
                      <div className="flex flex-wrap gap-1">
                        {e.evidence_ids.length ? e.evidence_ids.map((id) => <EvidenceChip key={id} id={id} />) : <span className="text-xs text-attaque-fg">Aucune preuve</span>}
                      </div>
                    </div>
                  </li>
                ))}
              </ol>
            </>
          );
        }}
      </QueryView>
    </Panel>
  );
}

// --- ATT&CK ---------------------------------------------------------------------

const TACTICS = [
  "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
  "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact",
];

export function AttackTab({ inv }: { inv: Investigation }) {
  const q = useAttack(inv.id);
  const [selected, setSelected] = useState<AttackMapping | null>(null);
  const byTactic = useMemo(() => {
    const m = new Map<string, AttackMapping[]>();
    for (const t of q.data?.techniques ?? []) m.set(t.tactic, [...(m.get(t.tactic) ?? []), t]);
    return m;
  }, [q.data]);
  // Colonnes Enterprise classiques, plus les tactiques renvoyées hors de cette liste (ex. « Stealth » des versions récentes d'ATT&CK).
  const columns = useMemo(() => {
    const extra = [...byTactic.keys()].filter((t) => !TACTICS.includes(t));
    const at = TACTICS.indexOf("Defense Evasion") + 1;
    return [...TACTICS.slice(0, at), ...extra, ...TACTICS.slice(at)];
  }, [byTactic]);
  return (
    <div className="space-y-4">
      <Panel title="Matrice MITRE ATT&CK (Enterprise)" bodyClassName="p-3">
        <QueryView q={q}>
          {({ provisional, techniques: list }) => (
            <>
              {provisional ? (
                <p className="mb-3 rounded border border-collecte/40 bg-collecte/10 px-3 py-2 text-xs text-collecte-fg">
                  Candidats proposés par le RAG pendant l'enquête (confiance réduite). Les rattachements définitifs, justifiés par preuve et fragment, figurent dans le
                  rapport.
                </p>
              ) : null}
              <div className="overflow-x-auto">
                <div className="grid gap-1.5" style={{ gridTemplateColumns: `repeat(${columns.length}, minmax(78px, 1fr))`, minWidth: `${columns.length * 82}px` }}>
                  {columns.map((t) => {
                    const items = byTactic.get(t) ?? [];
                    return (
                      <div key={t} className="flex flex-col gap-1.5">
                        <div className={cn("rounded px-2 py-1.5 text-center text-[11px] font-semibold leading-tight", items.length ? "bg-navy text-white" : "bg-muted text-muted-foreground")}>{t}</div>
                        {items.map((m) => (
                          <button
                            key={m.technique_id}
                            type="button"
                            onClick={() => setSelected(m)}
                            className={cn(
                              "rounded border px-2 py-1.5 text-left text-[11px] leading-tight transition-colors hover:ring-2 hover:ring-ring",
                              m.confidence >= 0.8 ? "border-agent bg-agent text-white" : m.confidence >= 0.6 ? "border-agent bg-agent/30" : "border-dashed border-agent/60 bg-transparent",
                              selected?.technique_id === m.technique_id && "ring-2 ring-ring",
                            )}
                            aria-pressed={selected?.technique_id === m.technique_id}
                          >
                            <div className="font-mono font-semibold">{m.technique_id}</div>
                            <div className="mt-0.5">{m.name}</div>
                            <div className="tabular mt-1 font-mono opacity-80">{pct(m.confidence)}</div>
                          </button>
                        ))}
                        {!items.length ? <div className="rounded border border-dashed px-2 py-3 text-center text-[11px] text-muted-foreground/60">—</div> : null}
                      </div>
                    );
                  })}
                </div>
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-4 text-xs text-muted-foreground">
                <span className="flex items-center gap-1.5">
                  <span className="inline-block size-3 rounded-sm bg-agent" /> confiance ≥ 80 %
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="inline-block size-3 rounded-sm border border-agent bg-agent/30" /> 60 à 79 %
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="inline-block size-3 rounded-sm border border-dashed border-agent/60" /> &lt; 60 % (hypothèse)
                </span>
                <span className="ml-auto">{list.length} technique(s) rattachée(s) par le RAG ATT&CK</span>
              </div>
            </>
          )}
        </QueryView>
      </Panel>

      <Panel title={selected ? `${selected.technique_id} · ${selected.name}` : "Justification"}>
        {selected ? (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              {selected.tactics.map((t) => (
                <Pill key={t} tone="agent">
                  {t}
                </Pill>
              ))}
              <a href={`https://attack.mitre.org/techniques/${selected.technique_id.replace(".", "/")}/`} target="_blank" rel="noreferrer" className="text-xs text-primary hover:underline">
                Fiche MITRE
              </a>
              <ConfidenceBar value={selected.confidence} className="w-48" />
            </div>
            <p className="text-sm">{selected.justification}</p>
            {selected.fragment_ids.length ? (
              <p className="text-xs text-muted-foreground">
                Fragments ATT&CK cités : <span className="font-mono">{selected.fragment_ids.join(", ")}</span>
              </p>
            ) : null}
            <div className="flex flex-wrap gap-1">
              {selected.evidence_ids.map((id) => (
                <EvidenceChip key={id} id={id} />
              ))}
            </div>
          </div>
        ) : (
          <p className="text-sm text-muted-foreground">Sélectionnez une technique pour afficher sa justification et ses preuves.</p>
        )}
      </Panel>
    </div>
  );
}
