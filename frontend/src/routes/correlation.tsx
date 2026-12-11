import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, CircleDashed, HelpCircle, Network, Play, ShieldAlert, XCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { EmptyState, ErrorState, Field, LoadingRows, PageHeader, Panel, QueryView } from "@/components/app/common";
import { LevelBadge, Pill, type Tone } from "@/components/app/badges";
import { useAlerts, useCorrelate, useCorrelation, useCorrelations, useHealth, useHostVulnerabilities } from "@/lib/queries";
import type { Correlation, CorrelationCheck } from "@/types/api";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/correlation")({
  head: () => ({ meta: [{ title: "Corrélation · SOC Investigator" }] }),
  validateSearch: (s: Record<string, unknown>): { alert?: string; id?: string } => ({
    ...(typeof s["alert"] === "string" ? { alert: s["alert"] } : {}),
    ...(typeof s["id"] === "string" ? { id: s["id"] } : {}),
  }),
  component: CorrelationPage,
});

const STEP_LABEL: Record<string, string> = {
  brute_force: "Force brute", successful_login: "Connexion réussie", post_auth_activity: "Activité post-authentification",
};
const SEVERITY_TONE: Record<string, Tone> = { critical: "attaque", high: "attaque", medium: "collecte", low: "neutral" };

function CheckIcon({ status }: { status: CorrelationCheck["status"] }) {
  if (status === "confirmed") return <CheckCircle2 className="size-4 text-controle-fg" aria-label="confirmée" />;
  if (status === "not_found") return <XCircle className="size-4 text-attaque-fg" aria-label="non trouvée" />;
  if (status === "partial") return <CircleDashed className="size-4 text-collecte-fg" aria-label="partielle" />;
  return <HelpCircle className="size-4 text-muted-foreground" aria-label="non concluante" />;
}

function CorrelationPage() {
  const { alert, id } = Route.useSearch();
  const navigate = useNavigate({ from: "/correlation" });
  const alerts = useAlerts({});
  const list = useCorrelations();
  const correlate = useCorrelate();
  const [selected, setSelected] = useState<string | undefined>(alert);
  // Fenêtre par défaut : celle de la corrélation automatique du service (PIPELINE_WINDOW_MIN).
  const health = useHealth();
  const [chosenWindow, setWindowMin] = useState<number | null>(null);
  const windowMin = chosenWindow ?? health.data?.pipeline?.window_min ?? 30;
  const current = useCorrelation(id ?? null);
  const autoRun = useRef(false);

  const run = (alertId: string) =>
    correlate.mutate({ alertId, windowMinutes: windowMin }, { onSuccess: (c) => void navigate({ search: { id: c.id }, replace: true }) });

  useEffect(() => {
    if (alert && !id && !autoRun.current) {
      autoRun.current = true;
      run(alert);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [alert, id]);

  return (
    <>
      <PageHeader
        title="Corrélation d'alertes"
        description="L'agent de corrélation relie les alertes Wazuh qui partagent un hôte, une adresse IP source ou un compte dans une fenêtre de temps, reconnaît des séquences d'attaque (force brute → connexion réussie → activité post-authentification) et vérifie chaque étape sur les événements bruts (wazuh-archives-*). Une séquence ne prouve pas à elle seule une compromission."
      />
      <div className="grid gap-4 lg:grid-cols-[24rem_1fr]">
        <div className="space-y-4">
          <Panel title="Corréler autour d'une alerte">
            <div className="space-y-2">
              <Select value={selected} onValueChange={setSelected}>
                <SelectTrigger aria-label="Alerte à corréler"><SelectValue placeholder="Choisir une alerte" /></SelectTrigger>
                <SelectContent>
                  {(alerts.data ?? []).slice(0, 100).map((a) => (
                    <SelectItem key={a.id} value={a.id}>{`[${a.wazuh_rule_id ?? "?"} · niv. ${a.rule_level}] ${a.host ?? "?"} — ${a.description.slice(0, 70)}`}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <label className="flex items-center gap-2 text-sm">
                Fenêtre ±
                <Input type="number" min={5} max={1440} value={windowMin} onChange={(e) => setWindowMin(Math.max(5, Math.min(1440, Number(e.target.value) || windowMin)))} className="w-24" aria-label="Fenêtre en minutes" />
                min
              </label>
              <Button className="w-full" disabled={!selected || correlate.isPending} onClick={() => selected && run(selected)}>
                <Play className="mr-1.5 size-4" />{correlate.isPending ? "Corrélation…" : "Corréler"}
              </Button>
            </div>
          </Panel>
          <Panel title="Corrélations enregistrées">
            <QueryView q={list} rows={4}>
              {(rows) => rows.length === 0 ? <div className="text-sm text-muted-foreground">Aucune corrélation pour l'instant.</div> : (
                <div className="space-y-1.5">
                  {rows.map((r) => (
                    <button type="button" key={r.id} onClick={() => void navigate({ search: { id: r.id }, replace: true })}
                      className={cn("w-full rounded-md border p-2 text-left text-sm hover:bg-accent/40", r.id === id && "border-primary bg-accent/40")}>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs">{r.id}</span>
                        <Pill tone={SEVERITY_TONE[r.severity ?? "low"] ?? "neutral"}>{r.score}/100</Pill>
                        {r.verified ? <Pill tone="controle">vérifiée</Pill> : null}
                      </div>
                      <div className="mt-0.5 truncate text-xs text-muted-foreground">{r.pattern ?? "aucune séquence"} · {r.alerts} alerte(s) · {r.entities?.hosts.join(", ")}</div>
                    </button>
                  ))}
                </div>
              )}
            </QueryView>
          </Panel>
        </div>
        <div>
          {!id ? (
            correlate.isPending ? <LoadingRows rows={8} /> : (
              <EmptyState title="Aucune corrélation sélectionnée" icon={<Network className="size-8" />}>
                Choisir une alerte : l'agent cherche les alertes liées (même hôte, même IP, même compte), reconnaît la séquence et la vérifie sur les journaux.
              </EmptyState>
            )
          ) : current.error ? <ErrorState error={current.error} onRetry={() => void current.refetch()} /> : current.isPending ? <LoadingRows rows={8} /> : (
            <CorrelationView c={current.data} />
          )}
        </div>
      </div>
    </>
  );
}

function CorrelationView({ c }: { c: Correlation }) {
  const best = c.patterns.find((p) => p.id === c.best_pattern);
  const host = c.entities.hosts[0];
  return (
    <div className="space-y-4">
      <Panel
        title={<span className="inline-flex items-center gap-2"><Network className="size-4" />{best?.name ?? "Aucune séquence reconnue"}</span>}
        actions={<div className="flex items-center gap-1.5"><Pill tone={SEVERITY_TONE[c.severity] ?? "neutral"}>score {c.score}/100</Pill>{c.verified ? <Pill tone="controle">vérifiée sur les événements bruts</Pill> : <Pill tone="collecte">à vérifier</Pill>}</div>}
      >
        <div className="space-y-3 text-sm">
          <p data-testid="correlation-conclusion">{c.conclusion}</p>
          <div className="flex items-start gap-2 rounded-md border border-collecte/40 bg-collecte/10 px-3 py-2 text-xs">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-collecte-fg" />
            <span>{c.caveat}</span>
          </div>
          <div className="grid gap-3 sm:grid-cols-4">
            <Field label="Hôtes">{c.entities.hosts.join(", ") || "—"}</Field>
            <Field label="IP sources"><span className="font-mono">{c.entities.source_ips.join(", ") || "—"}</span></Field>
            <Field label="Comptes">{c.entities.users.join(", ") || "—"}</Field>
            <Field label="Fenêtre">{new Date(c.window.start).toLocaleString("fr-FR")} → {new Date(c.window.end).toLocaleTimeString("fr-FR")}</Field>
          </div>
          {c.tactics.length ? <div className="flex flex-wrap gap-1.5">{c.tactics.map((t) => <Pill key={t} tone="agent">{t}</Pill>)}</div> : null}
        </div>
      </Panel>

      {best ? (
        <Panel title="Séquence">
          <ol className="relative space-y-3 border-l pl-5">
            {best.steps.map((s) => (
              <li key={s.name} className="relative">
                <span className="absolute -left-[1.6rem] top-1 size-3 rounded-full border-2 border-background bg-primary" />
                <div className="text-sm font-medium">{STEP_LABEL[s.name] ?? s.label}</div>
                <div className="text-xs text-muted-foreground">
                  {s.count} alerte(s) · règles {s.rules.join(", ")} · {s.first ? new Date(s.first).toLocaleTimeString("fr-FR") : ""}{s.last && s.last !== s.first ? ` → ${new Date(s.last).toLocaleTimeString("fr-FR")}` : ""}
                </div>
                {s.techniques.length ? <div className="mt-1 flex flex-wrap gap-1">{s.techniques.map((t) => <Pill key={t} tone="agent" className="font-mono">{t}</Pill>)}</div> : null}
              </li>
            ))}
          </ol>
        </Panel>
      ) : null}

      <Panel title="Vérifications sur les événements bruts (wazuh-archives-*)">
        <ul className="space-y-2" data-testid="correlation-checks">
          {c.verification.map((v) => (
            <li key={v.check} className="flex items-start gap-2 text-sm">
              <CheckIcon status={v.status} />
              <div>
                <div className="font-medium">{v.label}</div>
                <div className="text-xs text-muted-foreground">{v.detail}</div>
              </div>
            </li>
          ))}
          {c.verification.length === 0 ? <li className="text-sm text-muted-foreground">Aucune vérification applicable.</li> : null}
        </ul>
      </Panel>

      <Panel title={`Alertes corrélées (${c.alerts.length} sur ${c.candidates} candidates)`}>
        <Table>
          <TableHeader>
            <TableRow><TableHead>Heure</TableHead><TableHead>Hôte</TableHead><TableHead>Règle</TableHead><TableHead>Niveau</TableHead><TableHead>Étape</TableHead><TableHead>Description</TableHead></TableRow>
          </TableHeader>
          <TableBody>
            {c.alerts.map((a) => (
              <TableRow key={a.raw_ref}>
                <TableCell className="whitespace-nowrap font-mono text-xs">{new Date(a.timestamp).toLocaleTimeString("fr-FR")}</TableCell>
                <TableCell className="text-xs">{a.host}</TableCell>
                <TableCell className="font-mono text-xs"><Link to="/knowledge" search={{ q: a.rule_id }} className="hover:underline">{a.rule_id}</Link></TableCell>
                <TableCell><LevelBadge level={a.level} /></TableCell>
                <TableCell className="text-xs">{a.step ? STEP_LABEL[a.step] ?? a.step : "—"}</TableCell>
                <TableCell className="text-xs">{a.description}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Panel>
      {host ? <HostVulnerabilities host={host} /> : null}
    </div>
  );
}

function HostVulnerabilities({ host }: { host: string }) {
  const q = useHostVulnerabilities(host);
  return (
    <Panel title={<span className="inline-flex items-center gap-1.5"><ShieldAlert className="size-4" />Vulnérabilités de {host} (Wazuh, priorisées avec CISA KEV)</span>}>
      {q.error ? <ErrorState error={q.error} /> : q.isPending ? <LoadingRows rows={3} /> : q.data.items.length === 0 ? (
        <div className="text-sm text-muted-foreground">Aucune vulnérabilité connue pour cet hôte.</div>
      ) : (
        <Table>
          <TableHeader><TableRow><TableHead>CVE</TableHead><TableHead>Paquet</TableHead><TableHead>CVSS</TableHead><TableHead>KEV</TableHead><TableHead>Priorité</TableHead></TableRow></TableHeader>
          <TableBody>
            {q.data.items.map((v) => (
              <TableRow key={v.cve + v.package}>
                <TableCell className="font-mono text-xs"><Link to="/knowledge" className="hover:underline">{v.cve}</Link></TableCell>
                <TableCell className="text-xs">{v.package} {v.version}</TableCell>
                <TableCell className="font-mono text-xs">{v.score ?? "—"}</TableCell>
                <TableCell>{v.in_kev ? <Pill tone="attaque">KEV{v.ransomware === "Known" ? " · rançongiciels" : ""}</Pill> : <span className="text-xs text-muted-foreground">non</span>}</TableCell>
                <TableCell><Pill tone={v.priority === "critical" || v.priority === "high" ? "attaque" : "neutral"}>{v.priority}</Pill></TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Panel>
  );
}
