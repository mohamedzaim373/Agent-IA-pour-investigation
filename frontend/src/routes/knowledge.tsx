import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useMemo, useState, type FormEvent } from "react";
import { BookOpen, Database, ExternalLink, FileCode2, Filter, Library, Loader2, RefreshCw, Search, ShieldAlert, Sparkles } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { EmptyState, ErrorState, Field, LoadingRows, PageHeader, Panel, QueryView, StatCard } from "@/components/app/common";
import { Pill, type Tone } from "@/components/app/badges";
import { useAlertContext, useAlerts, useCve, useKbDocument, useKbReindex, useKbSearch, useKbStats, useMode, useReference } from "@/lib/queries";
import { useSettings } from "@/lib/settings";
import type { AlertContext, KbEvidenceHit, KbHit, KbSearchParams, KbStats } from "@/types/api";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/knowledge")({
  head: () => ({ meta: [{ title: "Base de connaissances · SOC Investigator" }] }),
  validateSearch: (s: Record<string, unknown>): { alert?: string; q?: string } => ({
    ...(typeof s["alert"] === "string" ? { alert: s["alert"] } : {}),
    ...(typeof s["q"] === "string" ? { q: s["q"] } : {}),
  }),
  component: KnowledgePage,
});

/** Libellés des collections lus dans le service (GET /api/reference). */
function useCollectionLabels(): Record<string, string> {
  const ref = useReference();
  return useMemo(() => Object.fromEntries((ref.data?.kb_collections ?? []).map((c) => [c.id, c.label])), [ref.data]);
}
// Couleur stable par source, quelle que soit la liste des sources présentes dans l'index.
const TONES: Tone[] = ["collecte", "agent", "controle", "ti", "attaque", "neutral"];
const toneOf = (source: string) => TONES[[...source].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 7) % TONES.length]!;
const STATUS_LABEL: Record<string, { label: string; tone: Tone }> = {
  ready: { label: "Index prêt", tone: "controle" },
  outdated: { label: "Index à mettre à jour", tone: "collecte" },
  indexing: { label: "Indexation en cours", tone: "collecte" },
  missing: { label: "Index absent : recherche lexicale de secours", tone: "attaque" },
  no_corpus: { label: "Corpus absent", tone: "attaque" },
  error: { label: "Erreur d'indexation", tone: "attaque" },
};

function SourcePill({ source }: { source: string }) {
  return <Pill tone={toneOf(source)}>{source}</Pill>;
}

function KnowledgePage() {
  const { alert, q } = Route.useSearch();
  const stats = useKbStats();
  const [doc, setDoc] = useState<string | null>(null);
  const [tab, setTab] = useState(alert !== undefined ? "alert" : "search");
  return (
    <>
      <PageHeader
        title="Base de connaissances"
        description="RAG hybride séparé des données du SIEM : règles et décodeurs Wazuh, MITRE ATT&CK, Sigma, Elastic, Splunk, NIST SP 800-61r3 et procédures de réponse, indexés dans Qdrant (vecteurs denses BGE + BM25, fusion RRF, filtres de métadonnées, reranking). La TI (KEV, NVD) est interrogée par recherche exacte."
        actions={<ReindexButton stats={stats.data} />}
      />
      <QueryView q={stats} rows={4}>{(s) => <Overview s={s} />}</QueryView>
      <Tabs value={tab} onValueChange={setTab} className="mt-4">
        <TabsList>
          <TabsTrigger value="search"><Search className="mr-1.5 size-4" />Recherche hybride</TabsTrigger>
          <TabsTrigger value="alert"><Sparkles className="mr-1.5 size-4" />Contexte d'une alerte</TabsTrigger>
          <TabsTrigger value="sources"><Library className="mr-1.5 size-4" />Sources et licences</TabsTrigger>
          <TabsTrigger value="ti"><ShieldAlert className="mr-1.5 size-4" />CVE (KEV, NVD)</TabsTrigger>
        </TabsList>
        <TabsContent value="search"><SearchPanel initial={q} onOpen={setDoc} /></TabsContent>
        <TabsContent value="alert"><AlertContextPanel alertId={alert ?? null} onOpen={setDoc} /></TabsContent>
        <TabsContent value="sources">{stats.data ? <SourcesPanel s={stats.data} /> : <LoadingRows />}</TabsContent>
        <TabsContent value="ti"><CvePanel /></TabsContent>
      </Tabs>
      <DocumentSheet id={doc} onClose={() => setDoc(null)} />
    </>
  );
}

function ReindexButton({ stats }: { stats?: KbStats }) {
  const { session } = useSettings();
  const reindex = useKbReindex();
  if (!session?.user.role.includes("soc_manager")) return null;
  return (
    <Button variant="outline" size="sm" disabled={reindex.isPending || stats?.status === "indexing"} onClick={() => reindex.mutate()}>
      <RefreshCw className={cn("mr-1.5 size-4", stats?.status === "indexing" && "animate-spin")} />
      Reconstruire l'index
    </Button>
  );
}

function Overview({ s }: { s: KbStats }) {
  const COLLECTION_LABEL = useCollectionLabels();
  const st = STATUS_LABEL[s.status] ?? { label: s.status, tone: "neutral" as Tone };
  const order = s.collections_order?.length ? s.collections_order : Object.keys(s.collections);
  const total = order.reduce((n, c) => n + (s.collections[c]?.documents ?? 0), 0);
  const indexed = order.reduce((n, c) => n + (s.collections[c]?.indexed ?? 0), 0);
  const progressDone = Object.values(s.progress ?? {}).reduce((n, p) => n + p.done, 0);
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Pill tone={st.tone}>{st.label}</Pill>
        <span className="text-muted-foreground">
          {s.backend} · encodeur <span className="font-mono text-foreground">{s.encoder ?? "—"}</span>
          {s.dim ? ` (${s.dim} dim.)` : ""} · reranker <span className="font-mono text-foreground">{s.reranker ?? "—"}</span>
          {s.built_at ? ` · construit le ${new Date(s.built_at).toLocaleString("fr-FR")}` : ""}
        </span>
        {s.status === "indexing" ? (
          <span className="inline-flex items-center gap-1 text-muted-foreground"><Loader2 className="size-3.5 animate-spin" />{progressDone} / {total} documents</span>
        ) : null}
      </div>
      {s.messages?.length ? <div className="rounded-md border border-collecte/40 bg-collecte/10 px-3 py-2 text-xs text-muted-foreground">{s.messages.at(-1)}</div> : null}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
        <StatCard label="Documents indexés" value={`${indexed.toLocaleString("fr-FR")} / ${total.toLocaleString("fr-FR")}`} tone="agent" hint="dans Qdrant" />
        {order.map((c) => {
          const col = s.collections[c];
          if (!col) return null;
          return (
            <StatCard key={c} label={COLLECTION_LABEL[c] ?? c} value={col.documents.toLocaleString("fr-FR")}
              hint={Object.entries(col.sources).map(([k, v]) => `${k} ${v}`).join(" · ")} />
          );
        })}
      </div>
    </div>
  );
}

function SearchPanel({ initial, onOpen }: { initial?: string; onOpen: (id: string) => void }) {
  const COLLECTION_LABEL = useCollectionLabels();
  const [text, setText] = useState(initial ?? "");
  const [collections, setCollections] = useState<string[]>([]);
  const [source, setSource] = useState("all");
  const [mitre, setMitre] = useState("");
  const [platform, setPlatform] = useState("all");
  const [mode, setMode] = useState<"hybrid" | "dense" | "sparse">("hybrid");
  const [rerank, setRerank] = useState(true);
  const [params, setParams] = useState<KbSearchParams | null>(initial ? { q: initial } : null);
  const q = useKbSearch(params);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setParams({
      q: text, collections, mode, rerank, k: 12, ...(source !== "all" ? { source } : {}), ...(mitre.trim() ? { mitre_id: mitre.trim().toUpperCase() } : {}),
      ...(platform !== "all" ? { platform } : {}),
    });
  };
  const toggle = (c: string) => setCollections((cur) => (cur.includes(c) ? cur.filter((x) => x !== c) : [...cur, c]));
  return (
    <div className="grid gap-4 lg:grid-cols-[22rem_1fr]">
      <Panel title={<span className="inline-flex items-center gap-1.5"><Filter className="size-4" />Requête et filtres</span>}>
        <form onSubmit={submit} className="space-y-3">
          <Input value={text} onChange={(e) => setText(e.target.value)} placeholder="ex. sshd brute force, powershell -enc, T1003.001, 5712" aria-label="Requête" />
          <div>
            <div className="mb-1 text-xs font-medium text-muted-foreground">Collections (toutes si aucune)</div>
            <div className="flex flex-wrap gap-1.5">
              {Object.entries(COLLECTION_LABEL).map(([c, label]) => (
                <button type="button" key={c} onClick={() => toggle(c)} aria-pressed={collections.includes(c)}
                  className={cn("rounded-full border px-2.5 py-0.5 text-xs", collections.includes(c) ? "border-primary bg-primary text-primary-foreground" : "hover:bg-accent")}>
                  {label}
                </button>
              ))}
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <Select value={source} onValueChange={setSource}>
              <SelectTrigger aria-label="Source"><SelectValue placeholder="Source" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Toutes les sources</SelectItem>
                {["Wazuh", "MITRE ATT&CK", "Sigma", "Elastic", "Splunk", "NIST", "Playbook"].map((x) => <SelectItem key={x} value={x}>{x}</SelectItem>)}
              </SelectContent>
            </Select>
            <Select value={platform} onValueChange={setPlatform}>
              <SelectTrigger aria-label="Plateforme"><SelectValue placeholder="Plateforme" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Toute plateforme</SelectItem>
                {["Windows", "Linux", "macOS"].map((x) => <SelectItem key={x} value={x}>{x}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>
          <Input value={mitre} onChange={(e) => setMitre(e.target.value)} placeholder="Filtre ATT&CK (ex. T1110, T1059.001)" aria-label="Filtre ATT&CK" />
          <div className="grid grid-cols-2 items-center gap-2">
            <Select value={mode} onValueChange={(v) => setMode(v as typeof mode)}>
              <SelectTrigger aria-label="Mode"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="hybrid">Hybride (dense + BM25)</SelectItem>
                <SelectItem value="dense">Dense seul (BGE)</SelectItem>
                <SelectItem value="sparse">BM25 seul</SelectItem>
              </SelectContent>
            </Select>
            <label className="flex items-center gap-2 text-sm"><Switch checked={rerank} onCheckedChange={setRerank} aria-label="Reranking" />Reranking</label>
          </div>
          <Button type="submit" className="w-full" disabled={text.trim().length < 2}><Search className="mr-1.5 size-4" />Rechercher</Button>
        </form>
      </Panel>
      <div>
        {!params ? (
          <EmptyState title="Recherche dans la base de connaissances" icon={<BookOpen className="size-8" />}>
            La recherche combine la similarité sémantique (BGE) et les correspondances exactes (BM25 : identifiants de règles et de techniques,
            commandes, chemins), fusionnées par RRF puis reclassées par un cross-encoder.
          </EmptyState>
        ) : q.error ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : q.isPending ? <LoadingRows rows={6} /> : (
          <div className="space-y-2">
            <div className="text-xs text-muted-foreground">
              {q.data.hits.length} résultat(s) · mode {String(q.data.trace["mode"] ?? mode)}
              {q.data.trace["reranker"] ? ` · reranker ${String(q.data.trace["reranker"])}` : ""}
              {q.data.trace["elapsed_ms"] !== undefined ? ` · ${String(q.data.trace["elapsed_ms"])} ms` : ""}
            </div>
            {q.data.hits.length === 0 ? <EmptyState title="Aucun document">Élargir les filtres ou reformuler la requête.</EmptyState> : null}
            {q.data.hits.map((h) => <HitCard key={h.doc_id} h={h} onOpen={onOpen} />)}
          </div>
        )}
      </div>
    </div>
  );
}

function HitCard({ h, onOpen }: { h: KbHit | KbEvidenceHit; onOpen: (id: string) => void }) {
  const COLLECTION_LABEL = useCollectionLabels();
  return (
    <button type="button" onClick={() => onOpen(h.doc_id)} className="w-full rounded-md border bg-card p-3 text-left transition-colors hover:bg-accent/40" data-testid="kb-hit">
      <div className="flex flex-wrap items-center gap-1.5">
        <SourcePill source={h.source} />
        <span className="text-xs text-muted-foreground">{COLLECTION_LABEL[h.collection] ?? h.collection} · {h.document_type}</span>
        {h.mitre_ids?.filter((t) => t.includes(".") || !h.mitre_ids.some((x) => x.startsWith(t + "."))).slice(0, 4).map((t) => <Pill key={t} tone="agent" className="font-mono">{t}</Pill>)}
        {h.platforms?.slice(0, 2).map((p) => <Pill key={p}>{p}</Pill>)}
        <span className="ml-auto font-mono text-xs text-muted-foreground" title="score final">{h.score.toFixed(3)}</span>
      </div>
      <div className="mt-1 font-medium">{h.title}</div>
      <div className="mt-0.5 line-clamp-2 text-sm text-muted-foreground">{h.snippet}</div>
      <div className="mt-1.5 flex flex-wrap gap-3 font-mono text-[11px] text-muted-foreground">
        <span>dense #{h.dense_rank ?? "—"}</span><span>BM25 #{h.sparse_rank ?? "—"}</span><span>RRF {h.rrf.toFixed(4)}</span>
        {h.rerank !== null && h.rerank !== undefined ? <span>rerank {h.rerank.toFixed(3)}</span> : null}
        <span className="truncate">{h.doc_id}</span>
      </div>
    </button>
  );
}

function AlertContextPanel({ alertId, onOpen }: { alertId: string | null; onOpen: (id: string) => void }) {
  const alerts = useAlerts({});
  const navigate = useNavigate({ from: "/knowledge" });
  const ctx = useAlertContext(alertId || null);
  return (
    <div className="space-y-4">
      <Panel title="Alerte">
        <Select value={alertId || undefined} onValueChange={(v) => void navigate({ search: { alert: v }, replace: true })}>
          <SelectTrigger aria-label="Alerte"><SelectValue placeholder="Choisir une alerte de la file" /></SelectTrigger>
          <SelectContent>
            {(alerts.data ?? []).slice(0, 80).map((a) => (
              <SelectItem key={a.id} value={a.id}>{`[${a.wazuh_rule_id ?? "?"} · niv. ${a.rule_level}] ${a.host ?? "?"} — ${a.description.slice(0, 80)}`}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        <p className="mt-2 text-xs text-muted-foreground">
          Stratégie de récupération : règle Wazuh exacte (rule.id) → règles parentes et décodeur → techniques ATT&CK de l'alerte et de la règle →
          recherche hybride des détections équivalentes filtrée par technique → procédures et sections NIST → reranking.
        </p>
      </Panel>
      {!alertId ? null : ctx.error ? <ErrorState error={ctx.error} onRetry={() => void ctx.refetch()} /> : ctx.isPending ? <LoadingRows rows={8} /> : <AlertContextView c={ctx.data} onOpen={onOpen} />}
    </div>
  );
}

function AlertContextView({ c, onOpen }: { c: AlertContext; onOpen: (id: string) => void }) {
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Panel title={<span className="inline-flex items-center gap-1.5"><FileCode2 className="size-4" />Règle déclenchée</span>}>
        {c.rule ? (
          <div className="space-y-2 text-sm">
            <button type="button" className="text-left font-medium hover:underline" onClick={() => onOpen(c.rule!.doc_id)}>{c.rule.title}</button>
            <div className="flex flex-wrap gap-1.5">
              <Pill tone="collecte">niveau {c.rule.level}</Pill>
              {c.rule.frequency ? <Pill tone="attaque">{c.rule.frequency} évén. / {c.rule.timeframe} s {c.rule.same.join(", ")}</Pill> : null}
              {c.rule.mitre_ids.filter((t) => t.includes(".") || !c.rule!.mitre_ids.some((x) => x.startsWith(t + "."))).map((t) => <Pill key={t} tone="agent" className="font-mono">{t}</Pill>)}
              {c.rule.groups.slice(0, 5).map((g) => <Pill key={g}>{g}</Pill>)}
            </div>
            {c.rule.parents.length ? <div className="text-xs text-muted-foreground">Parentes : {c.rule.parents.map((p) => p.title).join(" ; ")}</div> : null}
            {c.rule.decoder ? <div className="text-xs text-muted-foreground">Décodeur {c.rule.decoder.title} : {c.rule.decoder.fields.slice(0, 10).join(", ")}</div> : null}
            <pre className="max-h-56 overflow-auto rounded bg-muted p-2 font-mono text-xs">{c.rule.content}</pre>
          </div>
        ) : <div className="text-sm text-muted-foreground">Règle {c.alert.rule_id} absente de la base.</div>}
      </Panel>
      <Panel title="Techniques ATT&CK">
        {c.techniques.length === 0 ? <div className="text-sm text-muted-foreground">Aucune technique rattachée par l'alerte ou la règle.</div> : (
          <div className="space-y-3">
            {c.techniques.map((t) => (
              <div key={t.id} className="text-sm">
                <button type="button" className="font-medium hover:underline" onClick={() => onOpen(t.doc_id)}>{t.title}</button>
                <div className="text-xs text-muted-foreground">{t.tactics.join(", ")} · origine : {t.origin}</div>
                {t.detection[0] ? <div className="mt-1 text-xs">Détection : {t.detection[0]}</div> : null}
                {t.mitigations.length ? <div className="mt-0.5 text-xs text-muted-foreground">Mitigations : {t.mitigations.slice(0, 4).join(", ")}</div> : null}
              </div>
            ))}
            {c.related_techniques.length ? (
              <div className="border-t pt-2 text-xs text-muted-foreground">
                Techniques voisines (sémantique) : {c.related_techniques.map((t) => <button type="button" key={t.doc_id} onClick={() => onOpen(t.doc_id)} className="mr-2 underline-offset-2 hover:underline">{t.title}</button>)}
              </div>
            ) : null}
          </div>
        )}
      </Panel>
      <Panel title="Détections équivalentes (Sigma, Elastic, Splunk)" className="xl:col-span-2">
        <div className="grid gap-2 lg:grid-cols-3">
          {Object.entries(c.detections).map(([label, hits]) => (
            <div key={label} className="space-y-2">
              <div className="text-xs font-medium uppercase text-muted-foreground">{label}</div>
              {hits.length === 0 ? <div className="text-xs text-muted-foreground">—</div> : hits.map((h) => <HitCard key={h.doc_id} h={h} onOpen={onOpen} />)}
            </div>
          ))}
        </div>
      </Panel>
      <Panel title="Procédures de réponse">
        <div className="space-y-2">{c.procedures.map((h) => <HitCard key={h.doc_id} h={h} onOpen={onOpen} />)}</div>
      </Panel>
      <Panel title="Méthodologie (NIST SP 800-61r3)">
        <div className="space-y-2">{c.guidance.map((h) => <HitCard key={h.doc_id} h={h} onOpen={onOpen} />)}</div>
      </Panel>
      <Panel title="Trace de la récupération" className="xl:col-span-2">
        <ol className="space-y-1 text-xs">
          {c.trace.map((t, i) => (
            <li key={i} className="font-mono"><span className="text-foreground">{String(t["step"])}</span>{" "}
              <span className="text-muted-foreground">{JSON.stringify(Object.fromEntries(Object.entries(t).filter(([k]) => k !== "step")))}</span></li>
          ))}
        </ol>
        <div className="mt-2 text-xs text-muted-foreground">{c.elapsed_ms} ms · encodeur {c.index.encoder ?? "—"} · reranker {c.index.reranker ?? "—"}</div>
      </Panel>
    </div>
  );
}

function SourcesPanel({ s }: { s: KbStats }) {
  return (
    <div className="space-y-4">
      <Panel title={<span className="inline-flex items-center gap-1.5"><Database className="size-4" />Sources ingérées</span>}>
        <Table>
          <TableHeader>
            <TableRow><TableHead>Source</TableHead><TableHead>Version</TableHead><TableHead>Date</TableHead><TableHead className="text-right">Documents</TableHead><TableHead>Types</TableHead><TableHead>Licence</TableHead></TableRow>
          </TableHeader>
          <TableBody>
            {Object.entries(s.sources).map(([key, src]) => (
              <TableRow key={key}>
                <TableCell><SourcePill source={src.label} /></TableCell>
                <TableCell className="font-mono text-xs">{src.version ?? "—"}{src.commit ? <div className="text-muted-foreground">{src.commit.slice(0, 12)}</div> : null}</TableCell>
                <TableCell className="text-xs">{src.date ?? "—"}</TableCell>
                <TableCell className="text-right font-mono">{src.documents.toLocaleString("fr-FR")}</TableCell>
                <TableCell className="text-xs text-muted-foreground">{Object.entries(src.document_types).map(([k, v]) => `${k} ${v}`).join(", ")}</TableCell>
                <TableCell className="max-w-xs text-xs text-muted-foreground">{src.license ?? "—"}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        <div className="mt-2 text-xs text-muted-foreground">Corpus généré le {s.corpus_generated_at ? new Date(s.corpus_generated_at).toLocaleString("fr-FR") : "—"} · empreinte <span className="font-mono">{s.fingerprint?.slice(0, 16) ?? "—"}</span></div>
      </Panel>
      <Panel title="Threat Intelligence structurée (recherches exactes, pas d'embeddings)">
        <div className="grid gap-3 sm:grid-cols-4">
          <Field label="CISA KEV"><span className="font-mono">{s.ti.kev.count}</span> CVE · catalogue {s.ti.kev.catalog_version ?? "—"}</Field>
          <Field label="Rançongiciels (KEV)"><span className="font-mono">{s.ti.kev.ransomware_known}</span></Field>
          <Field label="NVD"><span className="font-mono">{s.ti.nvd.count}</span> fiches{s.ti.nvd.online ? " · API activée" : ""}</Field>
          <Field label="abuse.ch">{s.ti.abusech_configured ? "clé Auth-Key configurée" : "clé ABUSECH_AUTH_KEY absente"}</Field>
        </div>
        <div className="mt-2 text-xs text-muted-foreground">{s.ti.notice}</div>
      </Panel>
    </div>
  );
}

function CvePanel() {
  const [text, setText] = useState("CVE-2021-4034");
  const [id, setId] = useState<string | null>(null);
  const q = useCve(id);
  return (
    <div className="grid gap-4 lg:grid-cols-[22rem_1fr]">
      <Panel title="Fiche CVE">
        <form onSubmit={(e) => { e.preventDefault(); setId(text.trim().toUpperCase()); }} className="flex gap-2">
          <Input value={text} onChange={(e) => setText(e.target.value)} aria-label="CVE" placeholder="CVE-AAAA-NNNN" />
          <Button type="submit">Chercher</Button>
        </form>
        <p className="mt-2 text-xs text-muted-foreground">Catalogue CISA KEV (exploitation avérée) et NVD (CVSS, CWE) en base locale ; l'API NVD est interrogée pour une CVE absente.</p>
      </Panel>
      <div>
        {!id ? null : q.error ? <ErrorState error={q.error} /> : q.isPending ? <LoadingRows /> : (
          <Panel title={q.data.cve} actions={<Pill tone={q.data.priority === "critical" || q.data.priority === "high" ? "attaque" : "neutral"}>priorité {q.data.priority}</Pill>}>
            <div className="space-y-2 text-sm">
              <div>{q.data.summary}</div>
              <div className="text-xs text-muted-foreground">{q.data.priority_reason}</div>
              {q.data.kev ? (
                <div className="rounded-md border border-attaque/40 bg-attaque/10 p-2 text-xs">
                  <div className="font-medium">CISA KEV — {q.data.kev.name}</div>
                  <div>{q.data.kev.description}</div>
                  <div className="mt-1">Ajoutée le {q.data.kev.date_added} · échéance {q.data.kev.due_date} · rançongiciels : {q.data.kev.ransomware} · {q.data.kev.required_action}</div>
                </div>
              ) : null}
              {q.data.nvd ? (
                <div className="text-xs">
                  <div>CVSS {q.data.nvd.cvss.score ?? "—"} ({q.data.nvd.cvss.severity ?? "—"}, v{q.data.nvd.cvss.version ?? "?"}) <span className="font-mono text-muted-foreground">{q.data.nvd.cvss.vector}</span></div>
                  <div className="mt-1 text-muted-foreground">{q.data.nvd.description}</div>
                  <a href={q.data.nvd.url} target="_blank" rel="noreferrer" className="mt-1 inline-flex items-center gap-1 underline">NVD <ExternalLink className="size-3" /></a>
                </div>
              ) : null}
            </div>
          </Panel>
        )}
      </div>
    </div>
  );
}

function DocumentSheet({ id, onClose }: { id: string | null; onClose: () => void }) {
  const q = useKbDocument(id);
  const { enabled } = useMode();
  return (
    <Sheet open={!!id} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-2xl">
        <SheetHeader>
          <SheetTitle>{q.data?.title ?? id}</SheetTitle>
          <SheetDescription className="font-mono text-xs">{id}</SheetDescription>
        </SheetHeader>
        {!enabled ? null : q.error ? <ErrorState error={q.error} /> : q.isPending ? <LoadingRows /> : (
          <div className="space-y-3 p-4 text-sm">
            <div className="flex flex-wrap gap-1.5">
              <SourcePill source={q.data.source} />
              <Pill>{q.data.document_type}</Pill>
              {q.data.severity ? <Pill tone="collecte">{q.data.severity}</Pill> : null}
              {(q.data.mitre_ids ?? []).slice(0, 8).map((t) => <Pill key={t} tone="agent" className="font-mono">{t}</Pill>)}
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <Field label="Version">{q.data.version ?? "—"}</Field>
              <Field label="Mise à jour">{q.data.updated_at ?? "—"}</Field>
              <Field label="Licence">{q.data.license ?? "—"}</Field>
              <Field label="Source">{q.data.source_url ? <a className="inline-flex items-center gap-1 underline" href={q.data.source_url.startsWith("http") ? q.data.source_url : undefined} target="_blank" rel="noreferrer">{q.data.source_url.split("/").slice(-1)[0]} <ExternalLink className="size-3" /></a> : "—"}</Field>
            </div>
            <div>
              <div className="mb-1 text-xs font-medium text-muted-foreground">Contenu d'origine ({q.data.content_format ?? "texte"})</div>
              <pre className="max-h-[50vh] overflow-auto whitespace-pre-wrap rounded bg-muted p-3 font-mono text-xs" data-testid="kb-content">{q.data.content || q.data.text}</pre>
            </div>
            <details>
              <summary className="cursor-pointer text-xs text-muted-foreground">Texte indexé (dense + BM25)</summary>
              <pre className="mt-1 whitespace-pre-wrap rounded bg-muted p-2 text-xs">{q.data.text}</pre>
            </details>
          </div>
        )}
      </SheetContent>
    </Sheet>
  );
}
