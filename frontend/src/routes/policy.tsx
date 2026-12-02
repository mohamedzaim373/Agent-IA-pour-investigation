import { createFileRoute } from "@tanstack/react-router";
import { Ban, Check, Hand, Info, Lock, Minus } from "lucide-react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { LevelDecision, RiskClass } from "@/types/api";
import { usePolicy } from "@/lib/queries";
import { RISK_LABEL, fmtDuration } from "@/lib/labels";
import { Pill, RiskBadge, ToolName } from "@/components/app/badges";
import { CopyButton, Field, PageHeader, Panel, QueryView } from "@/components/app/common";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/policy")({
  head: () => ({ meta: [{ title: "Politique · SOC Investigator" }] }),
  component: PolicyPage,
});

const RISKS: RiskClass[] = ["lecture_interne", "lecture_externe", "action"];

function MatrixCell({ d, risk }: { d: LevelDecision; risk: RiskClass }) {
  const map: Record<LevelDecision, { label: string; cls: string; icon: typeof Check }> = {
    autorise: { label: "Libre", cls: "text-controle-fg", icon: Check },
    demander: { label: "Sur approbation", cls: "text-collecte-fg", icon: Hand },
    refuse: { label: "Interdit", cls: "text-attaque-fg", icon: Ban },
    non_implemente: { label: "Non implémenté", cls: "text-muted-foreground", icon: Minus },
  };
  const m = map[d];
  const Icon = m.icon;
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-sm font-medium", m.cls)}>
      <Icon className="size-4" />
      {m.label}
      {d === "autorise" && risk === "lecture_externe" ? <span className="text-xs font-normal text-muted-foreground">(liste blanche)</span> : null}
    </span>
  );
}

function PolicyPage() {
  const q = usePolicy();
  return (
    <>
      <PageHeader
        title="Politique et permissions"
        description="Lecture seule : la politique est un fichier versionné (config/policy.yaml), évalué par la passerelle d'outils et jamais par le LLM (GP-02). Cette page affiche la politique effectivement chargée par le service."
      />
      <QueryView q={q} rows={8}>
        {(p) => (
          <div className="space-y-4">
            <div className="flex items-start gap-3 rounded-md border border-controle/40 bg-controle/10 px-4 py-3 text-sm">
              <Lock className="mt-0.5 size-4 shrink-0 text-controle-fg" />
              <div>
                <div className="font-medium text-controle-fg">La passerelle décide, jamais le LLM. Aucune action irréversible n'est autorisée, quel que soit le niveau.</div>
                <div className="mt-0.5 text-xs text-muted-foreground">
                  L'agent agit avec les droits de l'analyste qui a lancé l'investigation (GP-03). Les clés d'API sont détenues par les connecteurs et ne sont jamais visibles du LLM
                  (GP-06).
                </div>
              </div>
            </div>

            <div className="flex items-start gap-3 rounded-md border px-4 py-3 text-sm">
              <Info className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
              <div className="text-muted-foreground">
                Votre rôle <span className="font-mono text-foreground">{p.my_role.role}</span> : autonomie maximale <span className="font-mono text-foreground">{p.my_role.max_autonomy}</span>, outils{" "}
                <span className="font-mono text-foreground">{p.my_role.tools.join(", ") || "aucun (lecture seule)"}</span>
                {p.my_role.can_approve ? ", validation des demandes" : ""}
                {p.my_role.can_read_audit ? ", lecture complète de l'audit" : ""}.
              </div>
            </div>

            <div className="grid gap-4 lg:grid-cols-4">
              <Panel title="Politique en vigueur">
                <div className="grid grid-cols-2 gap-3">
                  <Field label="Fichier">
                    <span className="font-mono">{p.source}</span>
                  </Field>
                  <Field label="Version">
                    <span className="font-mono">{p.version}</span>
                  </Field>
                  <Field label="Niveau maximal">
                    <span className="font-mono">{p.max_autonomy_level}</span>
                  </Field>
                  <Field label="Niveau par défaut">
                    <span className="font-mono">{p.default_level}</span>
                  </Field>
                </div>
                <div className="mt-3 flex items-center gap-1 text-xs text-muted-foreground" title={p.sha256}>
                  SHA-256 <code className="font-mono">{p.sha256.slice(0, 16)}…</code>
                  <CopyButton value={p.sha256} label="Copier l'empreinte de la politique" />
                </div>
              </Panel>
              <Panel title="Budgets par investigation (GP-05)">
                <div className="grid grid-cols-2 gap-3">
                  <Field label="Étapes">{p.budgets.max_steps}</Field>
                  <Field label="Appels d'outils">{p.budgets.max_tool_calls}</Field>
                  <Field label="Jetons">{p.budgets.max_tokens.toLocaleString("fr-FR")}</Field>
                  <Field label="Durée">{fmtDuration(p.budgets.max_duration_s)}</Field>
                  {p.budgets.max_consecutive_failures ? <Field label="Arrêt sur blocage">{p.budgets.max_consecutive_failures} échecs</Field> : null}
                  {p.approval_timeout_s ? <Field label="Délai de validation">{fmtDuration(p.approval_timeout_s)}</Field> : null}
                </div>
              </Panel>
              <Panel title="Sources externes autorisées">
                <ul className="space-y-1">
                  {p.external_whitelist.map((h) => (
                    <li key={h} className="font-mono text-xs">
                      {h}
                    </li>
                  ))}
                </ul>
              </Panel>
              <Panel title="Confidentialité (GP-08)">
                <div className="space-y-2 text-xs text-muted-foreground">
                  <div>
                    Domaines internes : <span className="font-mono text-foreground">{p.internal_domains.join(", ") || "—"}</span>
                  </div>
                  <div>{p.pseudonymize ? "Comptes, hôtes, e-mails et IP internes pseudonymisés avant tout envoi à un LLM externe." : "Pas de pseudonymisation configurée."}</div>
                  <div>Les observables internes ne sont jamais transmis à la TI externe.</div>
                </div>
              </Panel>
            </div>

            <Panel title="Matrice niveaux d'autonomie × classes de risque" bodyClassName="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-80">Niveau</TableHead>
                    {RISKS.map((r) => (
                      <TableHead key={r} title={p.risk_classes[r === "lecture_interne" ? "read_internal" : r === "lecture_externe" ? "read_external" : "action"]}>
                        {RISK_LABEL[r]}
                      </TableHead>
                    ))}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {p.levels.map((l) => (
                    <TableRow key={l.level} className={cn(!l.implemented && "opacity-60")}>
                      <TableCell>
                        <div className="flex items-center gap-2 font-medium">
                          <span className="font-mono">{l.level}</span> {l.name}
                          {l.level === p.default_level ? <Pill tone="agent">par défaut</Pill> : null}
                          {l.level === p.max_autonomy_level ? <Pill tone="controle">maximum SOC</Pill> : null}
                        </div>
                        <div className="mt-0.5 text-xs text-muted-foreground">{l.description}</div>
                      </TableCell>
                      {RISKS.map((r) => (
                        <TableCell key={r}>
                          <MatrixCell d={l.decisions[r]} risk={r} />
                        </TableCell>
                      ))}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <p className="flex items-center gap-1.5 border-t px-4 py-2 text-xs text-muted-foreground">
                <Info className="size-3.5" /> L'analyste peut abaisser le niveau d'une investigation, jamais le relever au-delà du maximum de la politique ni de celui de son rôle.
              </p>
            </Panel>

            <Panel title={`Outils déclarés (${p.tools.length})`} bodyClassName="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Outil</TableHead>
                    <TableHead>Description</TableHead>
                    <TableHead>Classe de risque</TableHead>
                    <TableHead>État</TableHead>
                    <TableHead>Vos droits</TableHead>
                    <TableHead className="text-right">Quota</TableHead>
                    <TableHead className="text-right">Fenêtre max.</TableHead>
                    <TableHead className="text-right">Délai</TableHead>
                    <TableHead>Contraintes</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {p.tools.map((t) => (
                    <TableRow key={t.name}>
                      <TableCell>
                        <ToolName tool={t.name} />
                      </TableCell>
                      <TableCell className="max-w-[320px] text-sm">{t.description}</TableCell>
                      <TableCell>
                        <RiskBadge risk={t.risk_class} />
                      </TableCell>
                      <TableCell>{t.enabled ? <Pill tone="controle">actif</Pill> : <Pill tone="attaque">désactivé</Pill>}</TableCell>
                      <TableCell>{t.granted ? <Pill tone="agent">autorisé</Pill> : <Pill>hors de votre rôle</Pill>}</TableCell>
                      <TableCell className="tabular text-right font-mono text-xs">{t.max_calls ?? "—"}</TableCell>
                      <TableCell className="tabular text-right font-mono text-xs">{t.max_window_hours !== undefined ? `${t.max_window_hours} h` : "—"}</TableCell>
                      <TableCell className="tabular text-right font-mono text-xs">{t.timeout_s !== undefined ? `${t.timeout_s} s` : "—"}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {[
                          t.allowed_indices?.length ? `index ${t.allowed_indices.join(", ")}` : null,
                          t.max_results ? `${t.max_results} résultats max.` : null,
                          t.allowed_providers?.length ? `sources ${t.allowed_providers.join(", ")}` : null,
                          t.forbid_internal ? "observables internes interdits" : null,
                        ]
                          .filter(Boolean)
                          .join(" · ") || "—"}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Panel>
          </div>
        )}
      </QueryView>
    </>
  );
}
