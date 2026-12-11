import { useMemo, useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { InvestigationStatus, Verdict } from "@/types/api";
import { useInvestigations, useReference } from "@/lib/queries";
import { STATUS_LABEL, VERDICT_LABEL, fmtDateTime, fmtDuration } from "@/lib/labels";
import { AutonomyBadge, LevelBadge, StatusBadge, VerdictBadge } from "@/components/app/badges";
import { EmptyState, ErrorState, LoadingRows, PageHeader } from "@/components/app/common";

export const Route = createFileRoute("/investigations/")({
  head: () => ({ meta: [{ title: "Investigations · SOC Investigator" }] }),
  component: InvestigationsPage,
});

function FilterSelect({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: [string, string][] }) {
  return (
    <div className="w-48">
      <Label className="mb-1 block text-xs text-muted-foreground">{label}</Label>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="tous">Tous</SelectItem>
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

function InvestigationsPage() {
  const q = useInvestigations();
  const [status, setStatus] = useState("tous");
  const [verdict, setVerdict] = useState("tous");
  const [level, setLevel] = useState("tous");
  const [analyst, setAnalyst] = useState("tous");
  const ref = useReference();
  const analysts = useMemo(() => [...new Set((q.data ?? []).map((i) => i.analyst))].sort(), [q.data]);
  const rows = (q.data ?? [])
    .filter((i) => status === "tous" || i.status === status)
    .filter((i) => verdict === "tous" || (verdict === "aucun" ? !i.verdict : i.verdict === verdict))
    .filter((i) => level === "tous" || i.autonomy_level === level)
    .filter((i) => analyst === "tous" || i.analyst === analyst);

  return (
    <>
      <PageHeader title="Investigations" description="Toutes les enquêtes menées par l'agent, avec leur niveau d'autonomie, leur verdict et la consommation du budget." />
      <div className="mb-3 flex flex-wrap items-end gap-3">
        <FilterSelect label="Statut" value={status} onChange={setStatus} options={(Object.keys(STATUS_LABEL) as InvestigationStatus[]).map((s) => [s, STATUS_LABEL[s]])} />
        <FilterSelect
          label="Verdict"
          value={verdict}
          onChange={setVerdict}
          options={[...(Object.keys(VERDICT_LABEL) as Verdict[]).map((v) => [v, VERDICT_LABEL[v]] as [string, string]), ["aucun", "Sans verdict"]]}
        />
        <FilterSelect label="Niveau d'autonomie" value={level} onChange={setLevel} options={(ref.data?.autonomy_levels ?? []).filter((l) => l.implemented).map((l) => [l.level, `${l.level} · ${l.name}`])} />
        <FilterSelect label="Analyste" value={analyst} onChange={setAnalyst} options={analysts.map((a) => [a, a])} />
      </div>

      <div className="rounded-md border bg-card">
        {q.error ? (
          <div className="p-4">
            <ErrorState error={q.error} onRetry={() => void q.refetch()} />
          </div>
        ) : q.isPending ? (
          <LoadingRows className="p-4" />
        ) : rows.length === 0 ? (
          <div className="p-4">
            <EmptyState title="Aucune investigation ne correspond aux filtres" />
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Investigation</TableHead>
                <TableHead>Alerte d'origine</TableHead>
                <TableHead>Statut</TableHead>
                <TableHead>Verdict</TableHead>
                <TableHead>Niveau</TableHead>
                <TableHead>Analyste</TableHead>
                <TableHead className="text-right">Appels</TableHead>
                <TableHead className="text-right">Durée</TableHead>
                <TableHead>Début</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((i) => (
                <TableRow key={i.id}>
                  <TableCell>
                    <Link to="/investigations/$id" params={{ id: i.id }} className="whitespace-nowrap font-mono text-xs font-medium text-primary hover:underline">
                      {i.id}
                    </Link>
                  </TableCell>
                  <TableCell className="max-w-[360px]">
                    <div className="flex items-center gap-2">
                      <LevelBadge level={i.alert.rule_level} />
                      <span className="truncate text-sm">{i.alert.description}</span>
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                      {i.alert.id} · {i.alert.host}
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
                  <TableCell className="text-sm">{i.analyst}</TableCell>
                  <TableCell className="tabular text-right font-mono text-xs">
                    {i.budget.tool_calls.used}/{i.budget.tool_calls.max}
                  </TableCell>
                  <TableCell className="tabular whitespace-nowrap text-right text-xs">{fmtDuration(i.budget.duration_s.used)}</TableCell>
                  <TableCell className="tabular whitespace-nowrap text-xs text-muted-foreground">{fmtDateTime(i.started_at)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </div>
    </>
  );
}
