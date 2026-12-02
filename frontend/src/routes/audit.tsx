import { useEffect, useMemo, useRef, useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { AuditVerify } from "@/types/api";
import { api, errorMessage } from "@/lib/api";
import { verifyChain } from "@/lib/audit-chain";
import { useAudit, useInvestigations, useMode } from "@/lib/queries";
import { DECISION_LABEL, fmtDateTime, shortId } from "@/lib/labels";
import { canReadAudit, useSettings } from "@/lib/settings";
import { DecisionBadge, Pill } from "@/components/app/badges";
import { EmptyState, ErrorState, HashText, LoadingRows, PageHeader } from "@/components/app/common";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/audit")({
  validateSearch: (s: Record<string, unknown>): { entry?: string; inv?: string } => ({
    ...(typeof s["entry"] === "string" ? { entry: s["entry"] } : {}),
    ...(typeof s["inv"] === "string" ? { inv: s["inv"] } : {}),
  }),
  head: () => ({ meta: [{ title: "Journal d'audit · SOC Investigator" }] }),
  component: AuditPage,
});

interface Result {
  /** Recalcul dans le navigateur à partir des lignes brutes (GET /api/audit/chain). */
  local: (AuditVerify & { engine?: string }) | { error: string };
  server: AuditVerify | { error: string };
}

function AuditPage() {
  const { entry, inv: invParam } = Route.useSearch();
  const [inv, setInv] = useState(invParam ?? "toutes");
  const all = useAudit(inv !== "toutes" && inv !== "—" ? { investigation_id: inv } : {});
  const qc = useQueryClient();
  const { mode } = useMode();
  const { session } = useSettings();
  const auditor = canReadAudit(session);
  const [actor, setActor] = useState("tous");
  const [decision, setDecision] = useState("toutes");
  const [result, setResult] = useState<Result | null>(null);
  const [checking, setChecking] = useState(false);
  const highlighted = useRef<HTMLTableRowElement | null>(null);

  const invs = useInvestigations();
  const invIds = useMemo(() => [...new Set([...(invs.data ?? []).map((i) => i.id), ...(all.data ?? []).map((e) => e.investigation_id)])].sort(), [invs.data, all.data]);
  const rows = (all.data ?? [])
    .filter((e) => inv === "toutes" || e.investigation_id === inv)
    .filter((e) => actor === "tous" || e.actor === actor)
    .filter((e) => decision === "toutes" || e.decision === decision)
    .slice()
    .reverse();

  useEffect(() => {
    if (entry && highlighted.current) highlighted.current.scrollIntoView({ block: "center" });
  }, [entry, all.data]);

  async function verify() {
    setChecking(true);
    try {
      const [local, server] = await Promise.all([
        api.auditChain().then((chain) => verifyChain(chain)).catch((e: unknown) => ({ error: errorMessage(e) })),
        api.verifyAudit().catch((e: unknown) => ({ error: errorMessage(e) })),
      ]);
      setResult({ local, server });
      void qc.invalidateQueries({ queryKey: [mode, "audit"] });
    } finally {
      setChecking(false);
    }
  }

  const verdict = result && !("error" in result.local) ? result.local : result && !("error" in result.server) ? result.server : null;
  const broken = verdict && !verdict.valid ? verdict.broken_at_seq : undefined;

  return (
    <>
      <PageHeader
        title="Journal d'audit"
        description="Enregistrement en ajout seul de chaque appel, décision et approbation. Chaque entrée contient l'empreinte SHA-256 de la précédente : toute modification a posteriori casse la chaîne (GT-01, GT-02)."
        actions={
          <>
            <Button onClick={() => void verify()} disabled={checking || !auditor} title={auditor ? "Recalcul complet de la chaîne, dans le navigateur et sur le serveur" : "Réservé aux rôles habilités à lire l'audit (auditeur, responsable SOC)"}>
              <ShieldQuestion /> {checking ? "Vérification…" : "Vérifier l'intégrité"}
            </Button>
          </>
        }
      />

      {!auditor ? (
        <p className="mb-4 rounded border border-collecte/40 bg-collecte/10 px-3 py-2 text-sm text-collecte-fg">
          Votre rôle donne accès aux entrées de vos propres investigations. La vérification complète de la chaîne est réservée aux rôles auditeur et responsable SOC.
        </p>
      ) : null}
      {result ? <VerifyBanner result={result} /> : null}

      <div className="mb-3 flex flex-wrap items-end gap-3">
        <FilterSelect label="Investigation" value={inv} onChange={setInv} all="toutes" options={invIds.map((i) => [i, i === "—" ? "Système (hors investigation)" : shortId(i)])} />
        <FilterSelect label="Acteur" value={actor} onChange={setActor} all="tous" options={[["agent", "Agent"], ["analyste", "Analyste"], ["systeme", "Système"]]} />
        <FilterSelect
          label="Décision"
          value={decision}
          onChange={setDecision}
          all="toutes"
          options={(Object.keys(DECISION_LABEL) as (keyof typeof DECISION_LABEL)[]).map((d) => [d, DECISION_LABEL[d]])}
        />
        {all.data ? <span className="ml-auto text-xs text-muted-foreground">{rows.length} entrée(s) affichée(s) sur {all.data.length}</span> : null}
      </div>

      <div className="rounded-md border bg-card">
        {all.error ? (
          <div className="p-4">
            <ErrorState error={all.error} onRetry={() => void all.refetch()} />
          </div>
        ) : all.isPending ? (
          <LoadingRows className="p-4" rows={10} />
        ) : rows.length === 0 ? (
          <div className="p-4">
            <EmptyState title="Aucune entrée pour ces filtres" />
          </div>
        ) : (
          <div className="max-h-[calc(100vh-280px)] overflow-auto">
            <Table>
              <TableHeader className="sticky top-0 z-10 bg-card">
                <TableRow>
                  <TableHead className="w-14">Seq</TableHead>
                  <TableHead className="w-36">Horodatage</TableHead>
                  <TableHead>Investigation</TableHead>
                  <TableHead>Acteur</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Outil</TableHead>
                  <TableHead>Décision</TableHead>
                  <TableHead className="text-right">Durée</TableHead>
                  <TableHead>Empreinte précédente</TableHead>
                  <TableHead>Empreinte</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((e) => {
                  const isEntry = entry === e.id;
                  const isBroken = broken === e.seq;
                  return (
                    <TableRow
                      key={e.id}
                      ref={isEntry ? highlighted : undefined}
                      className={cn(isEntry && "bg-agent/15 ring-1 ring-inset ring-agent", isBroken && "bg-attaque/20 ring-1 ring-inset ring-attaque")}
                    >
                      <TableCell className="tabular font-mono text-xs">{e.seq}</TableCell>
                      <TableCell className="tabular whitespace-nowrap font-mono text-xs text-muted-foreground">{fmtDateTime(e.timestamp)}</TableCell>
                      <TableCell>
                        {e.investigation_id !== "—" ? (
                          <Link to="/investigations/$id" params={{ id: e.investigation_id }} title={e.investigation_id} className="whitespace-nowrap font-mono text-xs text-primary hover:underline">
                            {shortId(e.investigation_id)}
                          </Link>
                        ) : (
                          <span className="text-xs text-muted-foreground">système</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <Pill tone={e.actor === "agent" ? "agent" : e.actor === "analyste" ? "collecte" : "neutral"}>{e.actor}</Pill>
                        <div className="mt-0.5 text-[11px] text-muted-foreground">{e.actor_name}</div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {e.action}
                        {isBroken ? <div className="mt-0.5 font-sans text-[11px] font-medium text-attaque-fg">chaîne rompue ici</div> : null}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{e.tool ?? "—"}</TableCell>
                      <TableCell>
                        {e.decision ? <DecisionBadge decision={e.decision} /> : e.raw_decision ? <span className="font-mono text-xs">{e.raw_decision}</span> : <span className="text-xs text-muted-foreground">—</span>}
                        {e.reason ? (
                          <div className="mt-0.5 max-w-[280px] truncate text-[11px] text-muted-foreground" title={e.reason}>
                            {e.reason}
                          </div>
                        ) : null}
                      </TableCell>
                      <TableCell className="tabular text-right font-mono text-xs text-muted-foreground">{e.duration_ms !== undefined ? `${e.duration_ms} ms` : "—"}</TableCell>
                      <TableCell>
                        <HashText value={e.prev_hash} size={8} />
                      </TableCell>
                      <TableCell>
                        <HashText value={e.hash} size={8} />
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        )}
      </div>
    </>
  );
}

function VerifyBanner({ result }: { result: Result }) {
  const { local, server } = result;
  const main = !("error" in local) ? local : !("error" in server) ? server : null;
  if (!main) {
    return (
      <div role="alert" className="mb-4 rounded-md border border-attaque/50 bg-attaque/10 px-4 py-3 text-sm text-attaque-fg">
        Vérification impossible : {"error" in server ? server.error : ""}
      </div>
    );
  }
  const ok = main.valid;
  return (
    <div role="status" className={cn("mb-4 flex items-start gap-3 rounded-md border px-4 py-3 text-sm", ok ? "border-controle/50 bg-controle/10" : "border-attaque/50 bg-attaque/10")}>
      {ok ? <ShieldCheck className="mt-0.5 size-5 text-controle-fg" /> : <ShieldAlert className="mt-0.5 size-5 text-attaque-fg" />}
      <div className="space-y-1">
        <div className={cn("font-medium", ok ? "text-controle-fg" : "text-attaque-fg")}>
          {ok ? `Chaîne intègre : ${main.checked} entrées vérifiées` : `Chaîne rompue à l'entrée n° ${main.broken_at_seq ?? "?"}`}
        </div>
        <div className="space-y-0.5 text-xs text-muted-foreground">
          <div>
            {"error" in local
              ? `Vérification locale indisponible : ${local.error}`
              : `Vérification locale : ${local.checked} empreintes recalculées dans le navigateur (${local.engine === "webcrypto" ? "Web Crypto" : "SHA-256 JavaScript"}) — ${local.valid ? "intègre" : `rompue à l'entrée n° ${local.broken_at_seq ?? "?"}`}${local.head_hash ? ` · tête ${local.head_hash.slice(0, 16)}…` : ""}.`}
          </div>
          <div>
            {"error" in server
              ? `Vérification serveur indisponible : ${server.error}`
              : `Vérification serveur (GET /api/audit/verify) : ${server.valid ? `intègre, ${server.checked} entrées` : `rompue à l'entrée n° ${server.broken_at_seq ?? "?"}`}${server.head_hash ? ` · tête ${server.head_hash.slice(0, 16)}…` : ""}.`}
          </div>
          {!("error" in local) && !("error" in server) && local.head_hash && server.head_hash && local.head_hash !== server.head_hash ? (
            <div className="font-medium text-attaque-fg">Les têtes de chaîne locale et serveur diffèrent.</div>
          ) : null}
          {[...("error" in local ? [] : (local.errors ?? [])), ...("error" in server ? [] : (server.errors ?? []))].slice(0, 4).map((er, k) => (
            <div key={k} className="font-mono text-attaque-fg">
              {er}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function FilterSelect({ label, value, onChange, options, all }: { label: string; value: string; onChange: (v: string) => void; options: [string, string][]; all: string }) {
  return (
    <div className="w-52">
      <Label className="mb-1 block text-xs text-muted-foreground">{label}</Label>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={all}>{all === "tous" ? "Tous" : "Toutes"}</SelectItem>
          {options.map(([v, l]) => (
            <SelectItem key={v} value={v}>
              {l}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}
