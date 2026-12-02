import type { ReactNode } from "react";
import { FileDown, Printer } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { Investigation, Report } from "@/types/api";
import { useAudit, useReport } from "@/lib/queries";
import { fmtDateTime, pct } from "@/lib/labels";
import { downloadText } from "@/lib/report-markdown";
import { EnrichVerdict, NatureBadge, Pill, VerdictBadge } from "@/components/app/badges";
import { EmptyState, Field, HashText, JsonBlock, Panel, QueryView } from "@/components/app/common";
import { EvidenceChip, RichRefs } from "@/components/app/evidence";

const SEVERITY: Record<string, string> = { low: "faible", medium: "moyenne", high: "élevée", critical: "critique" };

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="break-inside-avoid">
      <h3 className="mb-2 border-b pb-1 text-sm font-semibold uppercase tracking-wide text-muted-foreground">{title}</h3>
      {children}
    </section>
  );
}

function Bullets({ items }: { items: string[] }) {
  if (!items.length) return <p className="text-sm text-muted-foreground">—</p>;
  return (
    <ul className="list-disc space-y-1 pl-5 text-sm [overflow-wrap:anywhere]">
      {items.map((i) => (
        <li key={i}>
          <RichRefs text={i} />
        </li>
      ))}
    </ul>
  );
}

export function ReportTab({ inv }: { inv: Investigation }) {
  const done = inv.status === "terminee" || inv.status === "arretee";
  const q = useReport(inv.id, done);
  if (!done) {
    return (
      <EmptyState title={inv.status === "bloquee" ? "Pas de rapport : l'investigation s'est terminée en erreur" : "Rapport en cours de construction"}>
        {inv.status === "bloquee"
          ? inv.stop_reason
          : "L'agent rédige le rapport à la fin de l'enquête, puis le valide : chaque affirmation doit citer une preuve. Les onglets Chronologie et ATT&CK montrent déjà les éléments provisoires."}
      </EmptyState>
    );
  }
  return (
    <QueryView q={q} rows={8}>
      {(r) => (
        <div className="space-y-3">
          <div className="no-print flex flex-wrap items-center justify-end gap-2">
            {inv.status === "arretee" ? <span className="mr-auto text-xs text-collecte-fg">Rapport partiel : investigation arrêtée manuellement.</span> : null}
            <Button
              variant="outline"
              size="sm"
              title="Rapport Markdown rendu par le serveur (report.md), avec l'annexe des preuves"
              onClick={() => r.markdown && downloadText(`rapport-${inv.id}.md`, r.markdown)}
              disabled={!r.markdown}
            >
              <FileDown /> Exporter en Markdown
            </Button>
            <Button variant="outline" size="sm" onClick={() => window.print()} title="Utilisez « Enregistrer au format PDF » dans la boîte d'impression">
              <Printer /> Imprimer / PDF
            </Button>
          </div>
          <ReportBody inv={inv} r={r} />
        </div>
      )}
    </QueryView>
  );
}

function ReportBody({ inv, r }: { inv: Investigation; r: Report }) {
  return (
    <article className="print-area space-y-6 rounded-md border bg-card p-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="text-xs uppercase tracking-wide text-muted-foreground">Rapport d'investigation</div>
          <h2 className="mt-1 text-lg font-semibold">
            <span className="font-mono">{inv.id}</span> — {inv.alert.description}
          </h2>
          <p className="mt-1 text-xs text-muted-foreground">Généré le {fmtDateTime(r.generated_at)} · chaque affirmation renvoie à ses preuves</p>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-2">
          <VerdictBadge verdict={r.verdict} />
          {r.severity ? <Pill tone={r.severity === "critical" || r.severity === "high" ? "attaque" : r.severity === "medium" ? "collecte" : "neutral"}>gravité : {SEVERITY[r.severity] ?? r.severity}</Pill> : null}
          {r.confidence !== undefined ? <Pill>confiance {pct(r.confidence)}</Pill> : null}
          {r.risk ? <Pill tone={r.risk.score >= 65 ? "attaque" : r.risk.score >= 40 ? "collecte" : "neutral"} title={r.risk.factors.join(" · ")}>risque {r.risk.score}/100</Pill> : null}
          {r.grounding !== undefined ? (
            <Pill tone={r.grounding >= 0.95 ? "controle" : "collecte"} title="Part des affirmations reliées à une preuve (ENF-01 : objectif ≥ 95 %)">
              ancrage {pct(r.grounding)}
            </Pill>
          ) : null}
        </div>
      </header>
      {r.stop_reason ? <p className="text-xs text-muted-foreground">Critère d'arrêt : {r.stop_reason}</p> : null}

      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <Field label="Hôte">
          <span className="font-mono">
            {inv.alert.host} ({inv.alert.agent_ip})
          </span>
        </Field>
        <Field label="Alerte">
          <span className="font-mono">
            {inv.alert.id} · règle {inv.alert.wazuh_rule_id}
          </span>
        </Field>
        <Field label="Niveau d'autonomie">
          <span className="font-mono">{inv.autonomy_level}</span>
        </Field>
        <Field label="Analyste">{inv.analyst}</Field>
      </div>

      <Section title="Résumé">
        <p className="text-sm leading-relaxed [overflow-wrap:anywhere]">
          <RichRefs text={r.summary || "—"} />
        </p>
      </Section>

      <Section title="Chronologie">
        {r.timeline.length ? (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-40">Horodatage</TableHead>
                <TableHead className="w-24">Nature</TableHead>
                <TableHead>Événement</TableHead>
                <TableHead className="w-28">ATT&CK</TableHead>
                <TableHead>Preuves</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {r.timeline.map((e) => (
                <TableRow key={e.id}>
                  <TableCell className="tabular whitespace-nowrap font-mono text-xs">{fmtDateTime(e.timestamp)}</TableCell>
                  <TableCell>
                    <NatureBadge nature={e.nature} />
                  </TableCell>
                  <TableCell className="text-sm [overflow-wrap:anywhere]">
                    {e.description} <span className="tabular font-mono text-[11px] text-muted-foreground">({pct(e.confidence)})</span>
                  </TableCell>
                  <TableCell className="font-mono text-xs">{e.attack_technique?.id ?? "—"}</TableCell>
                  <TableCell>
                    <div className="flex flex-wrap gap-1">
                      {e.evidence_ids.map((id) => (
                        <EvidenceChip key={id} id={id} />
                      ))}
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        ) : (
          <EmptyState title="Chronologie vide" />
        )}
      </Section>

      <Section title="Techniques MITRE ATT&CK">
        {r.techniques.length ? (
          <ul className="space-y-2 text-sm">
            {r.techniques.map((t) => (
              <li key={t.technique_id} className="flex flex-wrap items-baseline gap-2">
                <span className="font-mono font-semibold">{t.technique_id}</span>
                <span className="font-medium">{t.name}</span>
                <span className="text-xs text-muted-foreground">
                  {t.tactic} · confiance {pct(t.confidence)}
                </span>
                <span className="w-full text-muted-foreground">{t.justification}</span>
                <span className="flex flex-wrap gap-1">
                  {t.evidence_ids.map((id) => (
                    <EvidenceChip key={id} id={id} />
                  ))}
                </span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-muted-foreground">Aucune technique rattachée.</p>
        )}
      </Section>

      <Section title="Indicateurs de compromission">
        {r.iocs.length ? (
          <Table>
            <TableBody>
              {r.iocs.map((o) => (
                <TableRow key={o.id}>
                  <TableCell className="w-24 text-xs text-muted-foreground">{o.type}</TableCell>
                  <TableCell>
                    <code className="break-all font-mono text-xs">{o.value}</code>
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap gap-1.5">
                      {o.enrichments.map((e, k) => (
                        <span key={k} className="inline-flex items-center gap-1 text-xs">
                          {e.source} <EnrichVerdict e={e} />
                        </span>
                      ))}
                      {o.evidence_ids.slice(0, 3).map((id) => (
                        <EvidenceChip key={id} id={id} />
                      ))}
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        ) : (
          <p className="text-sm text-muted-foreground">Aucun IOC.</p>
        )}
      </Section>

      {r.correlation ? (
        <Section title="Corrélation d'alertes (vérifiée sur les événements bruts)">
          <div className="space-y-2 text-sm" data-testid="report-correlation">
            <div className="flex flex-wrap items-center gap-1.5">
              <Pill tone="agent" className="font-mono">{r.correlation.id}</Pill>
              <Pill>{r.correlation.pattern ?? "aucune séquence"}</Pill>
              <Pill tone={r.correlation.score >= 60 ? "attaque" : "collecte"}>score {r.correlation.score}/100</Pill>
              {r.correlation.verified ? <Pill tone="controle">vérifiée</Pill> : <Pill tone="collecte">non vérifiée</Pill>}
              {r.correlation.evidence_ids.slice(0, 3).map((e) => <EvidenceChip key={e} id={e} />)}
            </div>
            <ul className="space-y-1">
              {r.correlation.verification.map((c) => (
                <li key={c.check} className="text-xs"><span className={c.status === "confirmed" ? "text-controle-fg" : "text-collecte-fg"}>{c.status === "confirmed" ? "✔" : "?"}</span>{" "}
                  <span className="font-medium">{c.label}</span> — <span className="text-muted-foreground">{c.detail}</span></li>
              ))}
            </ul>
            <p>{r.correlation.conclusion}</p>
            <p className="text-xs text-muted-foreground">{r.correlation.caveat}</p>
          </div>
        </Section>
      ) : null}

      {r.vulnerabilities?.length ? (
        <Section title="Vulnérabilités de l'hôte (Wazuh · CISA KEV · NVD)">
          <Table>
            <TableHeader><TableRow><TableHead>CVE</TableHead><TableHead>Paquet</TableHead><TableHead>CVSS</TableHead><TableHead>KEV</TableHead><TableHead>Priorité</TableHead><TableHead>Preuves</TableHead></TableRow></TableHeader>
            <TableBody>
              {r.vulnerabilities.map((v) => (
                <TableRow key={v.cve}>
                  <TableCell className="font-mono text-xs">{v.cve}</TableCell>
                  <TableCell className="text-xs">{v.package ?? "—"} {v.version ?? ""}</TableCell>
                  <TableCell className="font-mono text-xs">{v.score ?? "—"}</TableCell>
                  <TableCell>{v.in_kev ? <Pill tone="attaque">KEV</Pill> : <span className="text-xs text-muted-foreground">non</span>}</TableCell>
                  <TableCell className="text-xs">{v.priority ?? "—"}</TableCell>
                  <TableCell><div className="flex flex-wrap gap-1">{v.evidence_ids.map((e) => <EvidenceChip key={e} id={e} />)}</div></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Section>
      ) : null}

      {r.investigation_steps?.length ? (
        <Section title="Étapes d'investigation recommandées (procédures et guides cités)">
          <Bullets items={r.investigation_steps} />
        </Section>
      ) : null}

      <div className="grid gap-6 md:grid-cols-3">
        <Section title="Périmètre impacté">
          <Bullets items={r.impacted_scope} />
        </Section>
        <Section title="Recommandations">
          <Bullets items={r.recommendations} />
        </Section>
        <Section title="Limites">
          <Bullets items={r.limits} />
        </Section>
      </div>

      {r.related_detections?.length ? (
        <Section title="Détections équivalentes (base de connaissances)">
          <ul className="space-y-1 text-sm">
            {r.related_detections.map((d) => (
              <li key={d.doc_id} className="flex flex-wrap items-center gap-1.5">
                <Pill>{d.source}</Pill><span>{d.title}</span>
                {d.mitre_ids.slice(0, 3).map((t) => <Pill key={t} tone="agent" className="font-mono">{t}</Pill>)}
                <EvidenceChip id={d.evidence_id} />
              </li>
            ))}
          </ul>
        </Section>
      ) : null}

      {r.references?.length ? (
        <Section title="Références (règles, techniques, procédures utilisées)">
          <ul className="space-y-1 text-sm" data-testid="report-references">
            {r.references.map((ref) => (
              <li key={ref.doc_id} className="flex flex-wrap items-center gap-1.5">
                <Pill>{ref.role}</Pill>
                {ref.url && ref.url.startsWith("http") ? <a href={ref.url} target="_blank" rel="noreferrer" className="hover:underline">{ref.title}</a> : <span>{ref.title}</span>}
                <span className="font-mono text-xs text-muted-foreground">{ref.doc_id}</span>
                <EvidenceChip id={ref.evidence_id} />
              </li>
            ))}
          </ul>
        </Section>
      ) : null}

      {r.detection_rules?.length ? (
        <Section title="Règles de détection proposées (Sigma, non déployées · EF-12)">
          <div className="space-y-2">
            {r.detection_rules.map((rule, k) => (
              <JsonBlock key={k} value={rule} maxHeight="16rem" />
            ))}
          </div>
        </Section>
      ) : null}
    </article>
  );
}

export function TraceTab({ inv }: { inv: Investigation }) {
  const q = useAudit({ investigation_id: inv.id });
  return (
    <div className="space-y-4">
      <Panel title="Versions enregistrées pour cette investigation (GT-05)">
        <div className="grid gap-4 md:grid-cols-2">
          <Field label="Modèle de langage">
            <span className="font-mono">{inv.versions.model}</span>
          </Field>
          <Field label="Prompt système">
            <span className="font-mono">{inv.versions.system_prompt}</span>
          </Field>
          <Field label="Politique">
            <span className="font-mono">{inv.versions.policy}</span>
          </Field>
          <Field label="Connecteurs">
            <span className="font-mono text-xs" title={inv.versions.connectors}>
              {inv.versions.connectors}
            </span>
          </Field>
        </div>
      </Panel>
      <Panel title={`Entrées d'audit (${q.data?.length ?? 0})`} bodyClassName="p-0">
        <QueryView q={q}>
          {(rows) => (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-14">Seq</TableHead>
                  <TableHead className="w-40">Horodatage</TableHead>
                  <TableHead>Acteur</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Outil</TableHead>
                  <TableHead>Décision</TableHead>
                  <TableHead>Empreinte</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((e) => (
                  <TableRow key={e.id}>
                    <TableCell className="tabular font-mono text-xs">{e.seq}</TableCell>
                    <TableCell className="tabular whitespace-nowrap font-mono text-xs">{fmtDateTime(e.timestamp)}</TableCell>
                    <TableCell className="text-xs">
                      {e.actor} · {e.actor_name}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{e.action}</TableCell>
                    <TableCell className="font-mono text-xs">{e.tool ?? "—"}</TableCell>
                    <TableCell className="text-xs">{e.decision ?? "—"}</TableCell>
                    <TableCell>
                      <HashText value={e.hash} />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </QueryView>
      </Panel>
    </div>
  );
}
