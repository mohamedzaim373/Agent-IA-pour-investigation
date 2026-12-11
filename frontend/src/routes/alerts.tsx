import { useEffect, useMemo, useState } from "react";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { Ban, FilePlus2, Play, Plus, RefreshCw, Search, Sparkles, Waypoints } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import type { Alert, AlertStatus, AutonomyLevel, LaunchRequest } from "@/types/api";
import { useAlerts, useCreateAlert, useDismissAlert, useHealth, useLabScenarios, useLaunch, usePolicy, useSyncAlerts } from "@/lib/queries";
import { fmtDateTime, fmtDuration, shortId } from "@/lib/labels";
import { levelRank, maxLevelFor } from "@/lib/policy";
import { canAct, useSettings } from "@/lib/settings";
import { LevelBadge, Pill, type Tone } from "@/components/app/badges";
import { EmptyState, ErrorState, Field, JsonBlock, LoadingRows, PageHeader } from "@/components/app/common";
import { MotifDialog } from "@/components/app/MotifDialog";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/alerts")({
  validateSearch: (s: Record<string, unknown>): { alert?: string } => (typeof s["alert"] === "string" ? { alert: s["alert"] } : {}),
  head: () => ({ meta: [{ title: "Alertes · SOC Investigator" }] }),
  component: AlertsPage,
});

const STATUS: Record<AlertStatus, { label: string; tone: Tone }> = {
  nouvelle: { label: "À traiter", tone: "collecte" },
  en_cours: { label: "Investigation en cours", tone: "agent" },
  traitee: { label: "Investiguée", tone: "controle" },
  classee: { label: "Classée sans suite", tone: "neutral" },
};
const SOURCE: Record<string, string> = {
  wazuh_sync: "Wazuh (synchronisation)", wazuh_webhook: "Wazuh (webhook)", manual: "Saisie manuelle", json: "Alerte collée",
  scenario: "Scénario du laboratoire", direct: "Lancement direct",
};

function AlertsPage() {
  const { alert: focus } = Route.useSearch();
  const navigate = Route.useNavigate();
  const [q, setQ] = useState("");
  const [levelMin, setLevelMin] = useState("0");
  const [host, setHost] = useState("tous");
  const [status, setStatus] = useState<"toutes" | AlertStatus>("toutes");
  const alerts = useAlerts({
    level_min: Number(levelMin), ...(host !== "tous" ? { host } : {}), ...(q.trim() ? { q: q.trim() } : {}), ...(status !== "toutes" ? { status } : {}),
  });
  const all = useAlerts();
  const health = useHealth();
  const hosts = useMemo(() => [...new Set((all.data ?? []).map((a) => a.host))].sort(), [all.data]);
  const selected = useMemo(() => (all.data ?? []).find((a) => a.id === focus) ?? null, [all.data, focus]);
  const [launch, setLaunch] = useState<Alert | null>(null);
  const [adding, setAdding] = useState(false);
  const [creating, setCreating] = useState(false);
  const sync = useSyncAlerts();
  const { session } = useSettings();
  const allowed = canAct(session);
  const select = (a: Alert | null) => void navigate({ search: a ? { alert: a.id } : {}, replace: true });

  return (
    <>
      <PageHeader
        title="Alertes Wazuh"
        description="File des alertes du SIEM : reçues par l'intégration Wazuh (webhook), synchronisées depuis l'indexeur, ou ajoutées par un analyste. Lancez une investigation pour confier l'enquête à l'agent."
        actions={
          <>
            <Button variant="outline" onClick={() => sync.mutate({ level_min: 0, hours: 24 })} disabled={!allowed || sync.isPending} title="Lire les alertes des dernières 24 h dans wazuh-alerts-*">
              <RefreshCw className={sync.isPending ? "animate-spin" : ""} /> Synchroniser Wazuh
            </Button>
            <Button variant="outline" onClick={() => setAdding(true)} disabled={!allowed}>
              <FilePlus2 /> Ajouter une alerte
            </Button>
            <Button onClick={() => setCreating(true)} disabled={!allowed}>
              <Plus /> Nouvelle investigation
            </Button>
          </>
        }
      />

      <div className="mb-3 flex flex-wrap items-end gap-3">
        <div className="relative w-72">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Rechercher (description, règle, IP…)" className="pl-8" aria-label="Rechercher une alerte" />
        </div>
        <FilterSelect label="Statut" value={status} onChange={(v) => setStatus(v as typeof status)} options={[["toutes", "Toutes"], ...Object.entries(STATUS).map(([k, v]) => [k, v.label] as [string, string])]} />
        <FilterSelect label="Niveau minimum" value={levelMin} onChange={setLevelMin} options={[["0", "Tous les niveaux"], ["7", "7 et plus"], ["10", "10 et plus"], ["13", "13 et plus"]]} />
        <FilterSelect label="Hôte" value={host} onChange={setHost} options={[["tous", "Tous les hôtes"], ...hosts.map((h) => [h, h] as [string, string])]} />
        {alerts.data ? <span className="ml-auto text-xs text-muted-foreground">{alerts.data.length} alerte(s)</span> : null}
      </div>

      <div className="rounded-md border bg-card">
        {alerts.error ? (
          <div className="p-4">
            <ErrorState error={alerts.error} onRetry={() => void alerts.refetch()} />
          </div>
        ) : alerts.isPending ? (
          <LoadingRows className="p-4" rows={8} />
        ) : alerts.data.length === 0 ? (
          <div className="p-4">
            {(all.data?.length ?? 0) === 0 ? (
              <EmptyState title="Aucune alerte reçue pour l'instant">
                Les alertes Wazuh arrivent ici en temps réel (intégration webhook{health.data?.backend === "live" ? " et lecture de l'indexeur" : ""}).
                {health.data?.backend === "simulation" ? " En laboratoire simulé, rejouez une attaque depuis le centre d'opérations ou synchronisez la file." : " Vous pouvez aussi synchroniser la file ou ajouter une alerte."}
              </EmptyState>
            ) : (
              <EmptyState title="Aucune alerte ne correspond aux filtres">Modifiez les filtres pour afficher d'autres alertes.</EmptyState>
            )}
          </div>
        ) : (
          <div className="max-h-[calc(100vh-260px)] overflow-auto">
            <Table>
              <TableHeader className="sticky top-0 z-10 bg-card">
                <TableRow>
                  <TableHead className="w-40">Horodatage</TableHead>
                  <TableHead className="w-16">Niveau</TableHead>
                  <TableHead className="w-20">Règle</TableHead>
                  <TableHead>Description</TableHead>
                  <TableHead>Hôte</TableHead>
                  <TableHead>Statut</TableHead>
                  <TableHead>Investigation</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {alerts.data.map((a) => (
                  <TableRow key={a.id} className={cn("cursor-pointer", selected?.id === a.id && "bg-accent/60")} onClick={() => select(a)}>
                    <TableCell className="tabular whitespace-nowrap text-xs text-muted-foreground">{fmtDateTime(a.timestamp || undefined)}</TableCell>
                    <TableCell>
                      <LevelBadge level={a.rule_level} />
                    </TableCell>
                    <TableCell className="font-mono text-xs">{a.wazuh_rule_id || "—"}</TableCell>
                    <TableCell className="max-w-[420px]">
                      <div className="truncate text-sm">{a.description}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                        {a.id}
                        {a.mitre_hint?.length ? ` · ${a.mitre_hint.join(" · ")}` : ""}
                      </div>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {a.host}
                      <div className="text-[11px] text-muted-foreground">{a.agent_ip}</div>
                    </TableCell>
                    <TableCell>
                      <Pill tone={STATUS[a.status].tone}>{STATUS[a.status].label}</Pill>
                    </TableCell>
                    <TableCell onClick={(e) => e.stopPropagation()}>
                      {a.investigation_id ? (
                        <Link to="/investigations/$id" params={{ id: a.investigation_id }} title={a.investigation_id} className="font-mono text-xs text-primary hover:underline">
                          {shortId(a.investigation_id)}
                        </Link>
                      ) : a.status === "nouvelle" ? (
                        <Button size="sm" variant="outline" className="h-7" disabled={!allowed} onClick={() => setLaunch(a)}>
                          <Play /> Lancer
                        </Button>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </div>

      <AlertSheet alert={selected} onClose={() => select(null)} onLaunch={(a) => setLaunch(a)} allowed={allowed} />
      <LaunchDialog alert={launch} onClose={() => setLaunch(null)} />
      <AddAlertDialog open={adding} onOpenChange={setAdding} onCreated={(a) => select(a)} />
      <NewInvestigationDialog open={creating} onOpenChange={setCreating} />
    </>
  );
}

function FilterSelect({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: [string, string][] }) {
  return (
    <div className="w-48">
      <Label className="mb-1 block text-xs text-muted-foreground">{label}</Label>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger aria-label={label}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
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

function AlertSheet({ alert, onClose, onLaunch, allowed }: { alert: Alert | null; onClose: () => void; onLaunch: (a: Alert) => void; allowed: boolean }) {
  const dismiss = useDismissAlert();
  const [dismissing, setDismissing] = useState(false);
  return (
    <Sheet open={!!alert} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
        {alert ? (
          <>
            <SheetHeader>
              <SheetTitle className="flex items-center gap-2">
                <LevelBadge level={alert.rule_level} /> <span className="font-mono">{alert.id}</span>
              </SheetTitle>
              <SheetDescription>{alert.description}</SheetDescription>
            </SheetHeader>
            <div className="mt-5 grid grid-cols-2 gap-3">
              <Field label="Statut">
                <Pill tone={STATUS[alert.status].tone}>{STATUS[alert.status].label}</Pill>
              </Field>
              <Field label="Origine">{SOURCE[alert.source] ?? alert.source}</Field>
              <Field label="Règle Wazuh">
                <span className="font-mono">{alert.wazuh_rule_id || "—"}</span>
              </Field>
              <Field label="Horodatage">{fmtDateTime(alert.timestamp || undefined)}</Field>
              <Field label="Hôte">
                <span className="font-mono">{alert.host}</span>
              </Field>
              <Field label="IP de l'agent">
                <span className="font-mono">{alert.agent_ip}</span>
              </Field>
              <Field label="Indices ATT&CK">{alert.mitre_hint?.length ? <span className="font-mono">{alert.mitre_hint.join(", ")}</span> : "—"}</Field>
              <Field label="Reçue le">{fmtDateTime(alert.received_at || undefined)}</Field>
              <Field label="Investigation">
                {alert.investigation_id ? (
                  <Link to="/investigations/$id" params={{ id: alert.investigation_id }} className="font-mono text-primary hover:underline">
                    {alert.investigation_id}
                  </Link>
                ) : (
                  "—"
                )}
              </Field>
            </div>
            <div className="mt-4 grid grid-cols-2 gap-2">
              <Button variant="outline" size="sm" asChild>
                <Link to="/knowledge" search={{ alert: alert.id }}><Sparkles /> Contexte (base de connaissances)</Link>
              </Button>
              <Button variant="outline" size="sm" asChild disabled={!allowed}>
                <Link to="/correlation" search={{ alert: alert.id }}><Waypoints /> Corréler les alertes liées</Link>
              </Button>
            </div>
            <div className="mt-5">
              <div className="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">JSON brut (donnée non fiable)</div>
              <JsonBlock value={alert.raw} maxHeight="26rem" />
            </div>
            {alert.status === "nouvelle" ? (
              <div className="mt-5 grid grid-cols-2 gap-2">
                <Button variant="outline" disabled={!allowed || dismiss.isPending} onClick={() => setDismissing(true)}>
                  <Ban /> Classer sans suite
                </Button>
                <Button disabled={!allowed} onClick={() => onLaunch(alert)}>
                  <Play /> Lancer l'investigation
                </Button>
              </div>
            ) : null}
            <MotifDialog
              open={dismissing}
              onOpenChange={setDismissing}
              title={`Classer l'alerte ${alert.id} sans suite`}
              description="L'alerte ne sera pas investiguée. Votre identité et le motif sont journalisés dans l'audit."
              confirmLabel="Classer sans suite"
              destructive
              pending={dismiss.isPending}
              placeholder="Ex. : test d'intrusion planifié, ticket SOC-1234."
              onConfirm={(motif) => dismiss.mutate({ id: alert.id, motif }, { onSuccess: () => setDismissing(false) })}
            />
          </>
        ) : null}
      </SheetContent>
    </Sheet>
  );
}

/** Choix du niveau d'autonomie, lu dans la politique du serveur : jamais au-delà du maximum SOC ni de celui du rôle. */
function LevelPicker({ value, onChange }: { value: AutonomyLevel | null; onChange: (l: AutonomyLevel) => void }) {
  const policy = usePolicy();
  const { session } = useSettings();
  const max = maxLevelFor(policy.data, session?.user.max_autonomy);
  const def = policy.data?.default_level ?? "N1";
  const current = value ?? (levelRank(def) <= levelRank(max) ? def : max);
  useEffect(() => {
    if (value === null && policy.data) onChange(current);
  }, [value, policy.data, current, onChange]);
  const b = policy.data?.budgets;
  if (policy.isPending) return <LoadingRows rows={3} />;
  return (
    <div className="space-y-2">
      <Label>Niveau d'autonomie</Label>
      <RadioGroup value={current} onValueChange={(v: string) => onChange(v as AutonomyLevel)} className="gap-2">
        {(policy.data?.levels ?? []).map((info) => {
          const l = info.level;
          const disabled = !info?.implemented || levelRank(l) > levelRank(max);
          return (
            <label
              key={l}
              htmlFor={`lvl-${l}`}
              className={cn("flex cursor-pointer items-start gap-3 rounded-md border px-3 py-2.5", current === l && !disabled && "border-agent bg-agent/10", disabled && "cursor-not-allowed opacity-50")}
            >
              <RadioGroupItem id={`lvl-${l}`} value={l} disabled={disabled} className="mt-0.5" />
              <div className="flex-1">
                <div className="flex items-center gap-2 text-sm font-medium">
                  <span className="font-mono">{l}</span> {info?.name}
                  {l === def ? <Pill tone="agent">par défaut</Pill> : null}
                  {!info?.implemented ? <Pill>décrit, non implémenté</Pill> : levelRank(l) > levelRank(max) ? <Pill>au-delà de votre maximum</Pill> : null}
                </div>
                <p className="mt-0.5 text-xs text-muted-foreground">{info?.description}</p>
              </div>
            </label>
          );
        })}
      </RadioGroup>
      <p className="text-xs text-muted-foreground">
        Maximum applicable : <span className="font-mono">{max}</span> (politique SOC {policy.data?.max_autonomy_level}, rôle {session?.user.max_autonomy}). Vous pouvez abaisser le
        niveau, jamais le relever.
      </p>
      {b ? (
        <div className="rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
          Budget : {b.max_steps} étapes · {b.max_tool_calls} appels d'outils · {b.max_tokens.toLocaleString("fr-FR")} jetons · {fmtDuration(b.max_duration_s)}
        </div>
      ) : null}
    </div>
  );
}

function useLaunchAndOpen(onDone: () => void) {
  const launch = useLaunch();
  const navigate = useNavigate();
  return {
    pending: launch.isPending,
    run: (req: LaunchRequest) =>
      launch.mutate(req, {
        onSuccess: (res) => {
          onDone();
          void navigate({ to: "/investigations/$id", params: { id: res.investigation_id } });
        },
      }),
  };
}

function LaunchDialog({ alert, onClose }: { alert: Alert | null; onClose: () => void }) {
  const [level, setLevel] = useState<AutonomyLevel | null>(null);
  const launch = useLaunchAndOpen(onClose);
  return (
    <Dialog open={!!alert} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Lancer l'investigation</DialogTitle>
          <DialogDescription>
            {alert ? (
              <>
                <span className="font-mono">{alert.id}</span> · {alert.description}
              </>
            ) : null}
          </DialogDescription>
        </DialogHeader>
        <LevelPicker value={level} onChange={setLevel} />
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>
            Annuler
          </Button>
          <Button disabled={!alert || !level || launch.pending} onClick={() => alert && level && launch.run({ alert_id: alert.id, autonomy_level: level })}>
            <Play /> {launch.pending ? "Lancement…" : "Lancer"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function parseObject(text: string): { value: Record<string, unknown> | null; error: string | null } {
  try {
    const v: unknown = JSON.parse(text);
    if (v && typeof v === "object" && !Array.isArray(v)) return { value: v as Record<string, unknown>, error: null };
    return { value: null, error: "Le JSON doit être un objet (une alerte Wazuh)." };
  } catch (e) {
    return { value: null, error: e instanceof Error ? `JSON invalide : ${e.message}` : "JSON invalide." };
  }
}

/** Champ JSON d'une alerte Wazuh ; l'exemple est la dernière alerte réellement reçue par la file. */
function AlertJsonField({ text, setText, rows, label, error }: { text: string; setText: (t: string) => void; rows: number; label: string; error: string | null }) {
  const latest = useAlerts();
  const sample = latest.data?.find((a) => a.source !== "manual" && a.raw && Object.keys(a.raw).length);
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs text-muted-foreground">Collez une alerte telle qu'écrite par Wazuh dans alerts.json.</span>
        <Button type="button" size="sm" variant="ghost" className="h-7 text-xs" disabled={!sample} onClick={() => sample && setText(JSON.stringify(sample.raw, null, 2))}
          title={sample ? `Alerte ${sample.id} (${sample.host})` : "Aucune alerte dans la file"}>
          Partir de la dernière alerte reçue
        </Button>
      </div>
      <Textarea value={text} onChange={(e) => setText(e.target.value)} rows={rows} spellCheck={false} className="font-mono text-xs" aria-invalid={!!error} aria-label={label}
        placeholder={'{ "timestamp": "…", "rule": { "id": "…", "level": … }, "agent": { "name": "…" }, … }'} />
      <p className={cn("text-xs", error ? "text-attaque-fg" : text.trim() ? "text-controle-fg" : "text-muted-foreground")}>
        {error ?? (text.trim() ? "Syntaxe JSON valide. Champs requis : rule, timestamp, agent.name." : "Champs requis : rule, timestamp, agent.name.")}
      </p>
    </div>
  );
}

type ManualFields = { title: string; host: string; user: string; timestamp: string; level: string; description: string };
const EMPTY_MANUAL: ManualFields = { title: "", host: "", user: "", timestamp: "", level: "8", description: "" };
const manualAlert = (m: ManualFields) => ({
  manual: true, title: m.title || "Alerte manuelle", host: m.host, user: m.user, timestamp: m.timestamp, level: Number(m.level) || 8, description: m.description,
});

function ManualForm({ m, setM }: { m: ManualFields; setM: (f: (x: ManualFields) => ManualFields) => void }) {
  const set = (k: keyof ManualFields) => (e: { target: { value: string } }) => setM((x) => ({ ...x, [k]: e.target.value }));
  return (
    <div className="grid grid-cols-2 gap-3">
      <div className="space-y-1">
        <Label htmlFor="m-title">Titre</Label>
        <Input id="m-title" value={m.title} onChange={set("title")} />
      </div>
      <div className="space-y-1">
        <Label htmlFor="m-host">
          Hôte <span className="text-attaque-fg">*</span>
        </Label>
        <Input id="m-host" value={m.host} onChange={set("host")} className="font-mono" placeholder="WIN10-01" />
      </div>
      <div className="space-y-1">
        <Label htmlFor="m-user">Compte</Label>
        <Input id="m-user" value={m.user} onChange={set("user")} className="font-mono" placeholder="LAB\jdoe" />
      </div>
      <div className="space-y-1">
        <Label htmlFor="m-ts">
          Horodatage (ISO 8601, UTC) <span className="text-attaque-fg">*</span>
        </Label>
        <Input id="m-ts" value={m.timestamp} onChange={set("timestamp")} className="font-mono" placeholder="2026-10-12T09:14:03Z" />
      </div>
      <div className="space-y-1">
        <Label htmlFor="m-level">Niveau (0–15)</Label>
        <Input id="m-level" type="number" min={0} max={15} value={m.level} onChange={set("level")} />
      </div>
      <div className="col-span-2 space-y-1">
        <Label htmlFor="m-desc">Description (les IP, domaines et empreintes citées seront vérifiées par l'agent)</Label>
        <Textarea id="m-desc" rows={3} value={m.description} onChange={set("description")} />
      </div>
    </div>
  );
}

/** Ajoute une alerte à la file (POST /api/alerts) : alerte Wazuh collée ou saisie manuelle. */
function AddAlertDialog({ open, onOpenChange, onCreated }: { open: boolean; onOpenChange: (o: boolean) => void; onCreated: (a: Alert) => void }) {
  const [source, setSource] = useState<"json" | "manuel">("json");
  const [text, setText] = useState("");
  const [m, setM] = useState<ManualFields>(EMPTY_MANUAL);
  const create = useCreateAlert();
  const parsed = parseObject(text);
  const ok = source === "json" ? !!parsed.value : !!m.host.trim() && !!m.timestamp.trim();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Ajouter une alerte à la file</DialogTitle>
          <DialogDescription>L'alerte est validée par le service (EF-01) puis ajoutée à la file ; vous pourrez lancer l'investigation ensuite.</DialogDescription>
        </DialogHeader>
        <Tabs value={source} onValueChange={(v: string) => setSource(v as typeof source)}>
          <TabsList>
            <TabsTrigger value="json">Alerte Wazuh (JSON)</TabsTrigger>
            <TabsTrigger value="manuel">Saisie manuelle</TabsTrigger>
          </TabsList>
          <TabsContent value="json" className="mt-3 space-y-1.5">
            <AlertJsonField text={text} setText={setText} rows={14} label="Alerte JSON" error={text.trim() ? parsed.error : null} />
          </TabsContent>
          <TabsContent value="manuel" className="mt-3">
            <ManualForm m={m} setM={setM} />
          </TabsContent>
        </Tabs>
        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Annuler
          </Button>
          <Button
            disabled={!ok || create.isPending}
            onClick={() => {
              const raw = source === "json" ? parsed.value : manualAlert(m);
              if (raw)
                create.mutate(raw, {
                  onSuccess: (a) => {
                    onOpenChange(false);
                    setM(EMPTY_MANUAL);
                    onCreated(a);
                  },
                });
            }}
          >
            Ajouter à la file
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** POST /api/investigations : scénario du laboratoire, alerte Wazuh collée ou saisie manuelle (enregistrée dans la file). */
function NewInvestigationDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const health = useHealth();
  const simulation = health.data?.backend === "simulation";
  const scenarios = useLabScenarios();
  const [source, setSource] = useState<"scenario" | "json" | "manuel">("json");
  const [level, setLevel] = useState<AutonomyLevel | null>(null);
  const [scenario, setScenario] = useState("");
  const [text, setText] = useState("");
  const [m, setM] = useState<ManualFields>(EMPTY_MANUAL);
  const launch = useLaunchAndOpen(() => onOpenChange(false));
  const parsed = parseObject(text);
  useEffect(() => {
    if (simulation) setSource((s) => (s === "json" ? "scenario" : s));
  }, [simulation]);
  const canSubmit = !!level && (source === "scenario" ? !!scenario : source === "json" ? !!parsed.value : !!m.host.trim() && !!m.timestamp.trim());

  function submit() {
    if (!level) return;
    if (source === "scenario") launch.run({ autonomy_level: level, scenario_id: scenario });
    else if (source === "json" && parsed.value) launch.run({ autonomy_level: level, alert: parsed.value });
    else launch.run({ autonomy_level: level, alert: manualAlert(m) });
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Nouvelle investigation</DialogTitle>
          <DialogDescription>L'alerte est validée par le service, enregistrée dans la file, puis confiée à l'agent.</DialogDescription>
        </DialogHeader>
        <Tabs value={source} onValueChange={(v: string) => setSource(v as typeof source)}>
          <TabsList>
            {simulation ? <TabsTrigger value="scenario">Scénario du laboratoire</TabsTrigger> : null}
            <TabsTrigger value="json">Alerte Wazuh (JSON)</TabsTrigger>
            <TabsTrigger value="manuel">Saisie manuelle</TabsTrigger>
          </TabsList>
          {simulation ? (
            <TabsContent value="scenario" className="mt-3 space-y-2">
              {scenarios.error ? (
                <ErrorState error={scenarios.error} onRetry={() => void scenarios.refetch()} />
              ) : scenarios.isPending ? (
                <LoadingRows rows={3} />
              ) : (
                <RadioGroup value={scenario} onValueChange={setScenario} className="gap-2">
                  {scenarios.data.map((s) => (
                    <label key={s.id} htmlFor={`sc-${s.id}`} className={cn("flex cursor-pointer items-start gap-3 rounded-md border px-3 py-2.5", scenario === s.id && "border-agent bg-agent/10")}>
                      <RadioGroupItem id={`sc-${s.id}`} value={s.id} className="mt-0.5" />
                      <div>
                        <div className="text-sm font-medium">
                          <span className="font-mono">{s.id}</span> — {s.name}
                        </div>
                        <p className="mt-0.5 text-xs text-muted-foreground">{s.description}</p>
                        {s.techniques.length ? <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">{s.techniques.join(" · ")}</p> : null}
                      </div>
                    </label>
                  ))}
                </RadioGroup>
              )}
              <p className="text-xs text-muted-foreground">Scénarios rejoués avec leur jeu de données propre (backend de simulation).</p>
            </TabsContent>
          ) : null}
          <TabsContent value="json" className="mt-3 space-y-1.5">
            <AlertJsonField text={text} setText={setText} rows={12} label="Alerte Wazuh JSON" error={text.trim() ? parsed.error : null} />
          </TabsContent>
          <TabsContent value="manuel" className="mt-3">
            <ManualForm m={m} setM={setM} />
          </TabsContent>
        </Tabs>
        <LevelPicker value={level} onChange={setLevel} />
        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Annuler
          </Button>
          <Button disabled={!canSubmit || launch.pending} onClick={submit}>
            <Play /> {launch.pending ? "Lancement…" : "Lancer l'investigation"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
