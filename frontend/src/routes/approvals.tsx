import { createFileRoute, Link } from "@tanstack/react-router";
import { CheckCircle2, XCircle } from "lucide-react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useApprovals } from "@/lib/queries";
import { approvalLabel, fmtDateTime, shortId } from "@/lib/labels";
import { canApprove, useSettings } from "@/lib/settings";
import { Pill, RiskBadge, ToolName } from "@/components/app/badges";
import { EmptyState, ErrorState, LoadingRows, PageHeader, Panel } from "@/components/app/common";
import { ApprovalBanner } from "@/components/investigation/LiveTab";

export const Route = createFileRoute("/approvals")({
  head: () => ({ meta: [{ title: "Approbations · SOC Investigator" }] }),
  component: ApprovalsPage,
});

function ApprovalsPage() {
  const all = useApprovals();
  const { session } = useSettings();
  const pending = (all.data ?? []).filter((a) => a.status === "en_attente");
  const history = (all.data ?? []).filter((a) => a.status !== "en_attente");

  return (
    <>
      <PageHeader
        title="Approbations"
        description="Toute action classée sensible par la politique attend la décision d'un analyste (EF-19). Chaque décision est enregistrée avec l'identité de l'analyste et son motif (GT-04)."
      />
      {!canApprove(session) ? (
        <p className="mb-4 rounded border border-collecte/40 bg-collecte/10 px-3 py-2 text-sm text-collecte-fg">Votre rôle permet de consulter les demandes, pas de les décider.</p>
      ) : null}

      {all.error ? (
        <ErrorState error={all.error} onRetry={() => void all.refetch()} />
      ) : all.isPending ? (
        <LoadingRows rows={4} />
      ) : (
        <div className="space-y-6">
          <section>
            <h2 className="mb-2 text-sm font-semibold">En attente ({pending.length})</h2>
            {pending.length === 0 ? (
              <EmptyState title="Aucune demande en attente" icon={<CheckCircle2 className="size-6 text-controle-fg" />}>
                L'agent n'attend aucune validation pour le moment.
              </EmptyState>
            ) : (
              <div className="space-y-3">
                {pending.map((a) => (
                  <ApprovalBanner key={a.id} approval={a} showInvestigation />
                ))}
              </div>
            )}
          </section>

          <Panel title={`Historique des décisions (${history.length})`} bodyClassName="p-0">
            {history.length === 0 ? (
              <div className="p-4">
                <EmptyState title="Aucune décision enregistrée" />
              </div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Demande</TableHead>
                    <TableHead>Investigation</TableHead>
                    <TableHead>Outil</TableHead>
                    <TableHead>Classe</TableHead>
                    <TableHead>Décision</TableHead>
                    <TableHead>Analyste</TableHead>
                    <TableHead>Motif</TableHead>
                    <TableHead>Décidée le</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {history.map((a) => (
                    <TableRow key={a.id}>
                      <TableCell className="font-mono text-xs">{approvalLabel(a.id)}</TableCell>
                      <TableCell>
                        <Link to="/investigations/$id" params={{ id: a.investigation_id }} title={a.investigation_id} className="whitespace-nowrap font-mono text-xs text-primary hover:underline">
                          {shortId(a.investigation_id)}
                        </Link>
                      </TableCell>
                      <TableCell>
                        <ToolName tool={a.tool} />
                      </TableCell>
                      <TableCell>
                        <RiskBadge risk={a.risk_class} />
                      </TableCell>
                      <TableCell>
                        {a.status === "approuvee" ? (
                          <Pill tone="controle">
                            <CheckCircle2 className="size-3" /> Approuvée
                          </Pill>
                        ) : a.status === "expiree" ? (
                          <Pill tone="neutral" title="Sans réponse dans le délai de la politique : vaut refus">
                            <XCircle className="size-3" /> Expirée
                          </Pill>
                        ) : (
                          <Pill tone="attaque">
                            <XCircle className="size-3" /> Refusée
                          </Pill>
                        )}
                      </TableCell>
                      <TableCell className="text-sm">{a.decided_by ?? "—"}</TableCell>
                      <TableCell className="max-w-[360px] text-sm text-muted-foreground">{a.motif ?? "—"}</TableCell>
                      <TableCell className="tabular whitespace-nowrap text-xs text-muted-foreground">{fmtDateTime(a.decided_at)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </Panel>
        </div>
      )}
    </>
  );
}
