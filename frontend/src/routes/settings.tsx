import { useState } from "react";
import { createFileRoute } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { RefreshCw, Save } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { qk, useConnectors, useHealth, useMode } from "@/lib/queries";
import { ROLE_LABEL, fmtDateTime } from "@/lib/labels";
import { setBaseUrl, setTheme, useSettings } from "@/lib/settings";
import { accountUrl, authConfig } from "@/lib/auth";
import { ConnectorDot } from "@/components/app/badges";
import { ErrorState, Field, LoadingRows, PageHeader, Panel } from "@/components/app/common";

export const Route = createFileRoute("/settings")({
  head: () => ({ meta: [{ title: "Paramètres · SOC Investigator" }] }),
  component: SettingsPage,
});

function SettingsPage() {
  const { baseUrl, theme, session } = useSettings();
  const [url, setUrl] = useState(baseUrl);
  const connectors = useConnectors();
  const health = useHealth();
  const qc = useQueryClient();
  const { mode } = useMode();
  const [testing, setTesting] = useState(false);

  async function testNow() {
    setTesting(true);
    try {
      qc.setQueryData(qk.connectors(mode), await api.connectors(true));
      toast.success("Connecteurs contrôlés.");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Contrôle impossible.");
    } finally {
      setTesting(false);
    }
  }

  return (
    <>
      <PageHeader title="Paramètres" description="Service, modèle de langage, état réel des connecteurs de la passerelle et préférences de l'interface." />
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Service">
          {health.error ? (
            <ErrorState error={health.error} onRetry={() => void health.refetch()} />
          ) : health.isPending ? (
            <LoadingRows rows={3} />
          ) : (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="État">{health.data.status === "ok" ? "Opérationnel" : health.data.status}</Field>
              <Field label="Sources">
                <span className="font-mono">{health.data.backend === "simulation" ? "laboratoire simulé (BACKEND=simulation)" : "Wazuh, MISP et TI réels (BACKEND=live)"}</span>
              </Field>
              <Field label="Base de données">
                <span className="font-mono">{health.data.database}</span>
              </Field>
              <Field label="Base ATT&CK">
                <span className="font-mono">{health.data.attack_kb}</span>
              </Field>
              <Field label="Politique">
                <span className="font-mono">v{health.data.policy_version}</span>
              </Field>
              <Field label="Session">
                {session ? `${session.user.name} (${session.user.analyst_id}) · ${ROLE_LABEL[session.user.role]}` : "—"}
              </Field>
              <Field label="Authentification">
                <span className="font-mono">
                  {health.data.auth === "token" ? "jetons de service" : health.data.auth === "keycloak" ? "Keycloak (OpenID Connect)" : "Keycloak + jetons de service"}
                </span>
              </Field>
              {authConfig().keycloak ? (
                <Field label="Realm Keycloak">
                  <span className="font-mono">
                    {authConfig().keycloak?.realm} · {authConfig().keycloak?.url}
                  </span>
                  {session?.provider === "keycloak" && accountUrl() ? (
                    <a href={accountUrl() ?? "#"} target="_blank" rel="noreferrer" className="ml-2 text-primary hover:underline">
                      Mon compte
                    </a>
                  ) : null}
                </Field>
              ) : null}
            </div>
          )}
          <form
            className="mt-5 space-y-1.5"
            onSubmit={(e) => {
              e.preventDefault();
              const value = url.trim();
              if (value.startsWith("/")) {
                setBaseUrl(value);
                toast.success(`Chemin de l'API enregistré : ${value}`);
                return;
              }
              try {
                const parsed = new URL(value);
                setBaseUrl(parsed.toString());
                toast.success(`URL de l'API enregistrée : ${parsed.origin}`);
              } catch {
                toast.error("URL invalide (exemples : /api ou http://192.168.56.40:8000/api).");
              }
            }}
          >
            <Label htmlFor="api-url">Adresse de l'API</Label>
            <div className="flex gap-2">
              <Input id="api-url" value={url} onChange={(e) => setUrl(e.target.value)} className="font-mono text-sm" placeholder="/api" />
              <Button type="submit" variant="outline">
                <Save /> Enregistrer
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              Par défaut <code className="font-mono">/api</code> : l'interface et l'API sont servies par le même processus (uvicorn app.api:app). À modifier seulement pour
              piloter un autre service (celui-ci doit alors autoriser l'origine via <code className="font-mono">CORS_ORIGINS</code>).
            </p>
          </form>
          <div className="mt-5 flex items-center justify-between gap-4">
            <div>
              <Label htmlFor="set-theme" className="text-sm">
                Thème sombre
              </Label>
              <p className="text-xs text-muted-foreground">Thème par défaut de la console.</p>
            </div>
            <Switch id="set-theme" checked={theme === "dark"} onCheckedChange={(v) => setTheme(v ? "dark" : "light")} />
          </div>
        </Panel>

        <Panel title="Modèle de langage">
          {health.data ? (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Fournisseur">
                <span className="font-mono">{health.data.llm}</span>
              </Field>
              <Field label="Modèle">
                <span className="font-mono">{health.data.llm_model}</span>
              </Field>
            </div>
          ) : (
            <LoadingRows rows={2} />
          )}
          <p className="mt-4 text-xs text-muted-foreground">
            Le modèle se choisit côté serveur par la variable <code className="font-mono">LLM_PROVIDER</code> (offline, ollama, groq) : ENF-07. Avec une API externe, les
            données personnelles sont pseudonymisées avant tout envoi (GP-08). Les versions exactes (modèle, prompt système, politique) sont enregistrées avec chaque
            investigation, onglet « Traçabilité ».
          </p>
        </Panel>

        <Panel
          title="Connecteurs"
          className="xl:col-span-2"
          bodyClassName="p-0"
          actions={
            <Button size="sm" variant="outline" className="h-7" onClick={() => void testNow()} disabled={testing}>
              <RefreshCw className={testing ? "animate-spin" : ""} /> Tester maintenant
            </Button>
          }
        >
          {connectors.error ? (
            <div className="p-4">
              <ErrorState error={connectors.error} onRetry={() => void connectors.refetch()} />
            </div>
          ) : connectors.isPending ? (
            <LoadingRows className="p-4" rows={7} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Connecteur</TableHead>
                  <TableHead>Rôle</TableHead>
                  <TableHead>État</TableHead>
                  <TableHead>Détail</TableHead>
                  <TableHead className="text-right">Latence</TableHead>
                  <TableHead>Dernier contrôle</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {connectors.data.map((c) => (
                  <TableRow key={c.name}>
                    <TableCell className="font-medium">{c.name}</TableCell>
                    <TableCell className="text-sm text-muted-foreground">{c.role}</TableCell>
                    <TableCell>
                      <span className="inline-flex items-center gap-2 text-sm">
                        <ConnectorDot status={c.status} />
                        {c.status === "ok" ? "Opérationnel" : c.status === "degrade" ? "Dégradé" : "Hors ligne"}
                      </span>
                    </TableCell>
                    <TableCell className="max-w-[360px] text-xs text-muted-foreground [overflow-wrap:anywhere]">{c.detail}</TableCell>
                    <TableCell className="tabular text-right font-mono text-xs">{Math.round(c.latency_ms)} ms</TableCell>
                    <TableCell className="tabular whitespace-nowrap text-xs text-muted-foreground">{fmtDateTime(c.last_check)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Panel>
      </div>
    </>
  );
}
