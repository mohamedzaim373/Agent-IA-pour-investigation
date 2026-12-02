import { useState, type FormEvent } from "react";
import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { KeyRound, LogIn, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api, errorMessage } from "@/lib/api";
import { authConfig, keycloakEnabled, keycloakError, loginWithKeycloak } from "@/lib/auth";
import { useHealth } from "@/lib/queries";
import { setSession } from "@/lib/settings";

export const Route = createFileRoute("/login")({
  head: () => ({ meta: [{ title: "Connexion · SOC Investigator" }] }),
  component: LoginPage,
});

function LoginPage() {
  const navigate = useNavigate();
  const health = useHealth();
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!token.trim()) {
      setError("Jeton d'accès requis.");
      return;
    }
    setPending(true);
    try {
      const res = await api.login(token.trim());
      setSession({ token: res.access_token, user: res.user, provider: "token" });
      void navigate({ to: "/" });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="grid min-h-screen lg:grid-cols-[1fr_480px]">
      <div className="relative hidden flex-col justify-between bg-navy p-10 text-white lg:flex">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="size-6" />
          <span className="font-semibold">SOC Investigator</span>
        </div>
        <div className="max-w-lg">
          <h1 className="text-3xl font-semibold leading-tight">Une alerte arrive. L'agent enquête. Vous gardez la main.</h1>
          <p className="mt-4 text-white/75">
            L'agent planifie l'investigation, interroge Wazuh, la Threat Intelligence, MISP et MITRE ATT&CK, puis construit une chronologie où chaque fait cite sa preuve. Chaque action
            passe par une passerelle qui contrôle les permissions et journalise tout.
          </p>
          <dl className="mt-8 grid grid-cols-3 gap-4 text-sm">
            {[
              ["Autonomie bornée", "Lecture seule par défaut"],
              ["Permissions", "La passerelle décide"],
              ["Traçabilité", "Audit chaîné SHA-256"],
            ].map(([t, d]) => (
              <div key={t} className="border-l-2 border-controle pl-3">
                <dt className="font-medium">{t}</dt>
                <dd className="text-white/70">{d}</dd>
              </div>
            ))}
          </dl>
        </div>
        <p className="text-xs text-white/60">ENSA Béni Mellal · Cybersécurité et IA · Prototype de laboratoire</p>
      </div>

      <div className="flex items-center justify-center p-8">
        <form onSubmit={submit} className="w-full max-w-sm space-y-5">
          <div>
            <h2 className="text-xl font-semibold">Connexion</h2>
            <p className="mt-1 text-sm text-muted-foreground">Interface authentifiée de l'analyste (ENF-05).</p>
          </div>

          {keycloakEnabled() ? (
            <div className="space-y-2">
              <Button type="button" className="w-full" onClick={() => loginWithKeycloak("/")}>
                <LogIn /> Se connecter avec Keycloak
              </Button>
              <p className="text-xs text-muted-foreground">
                Authentification unique du SOC (realm <span className="font-mono">{authConfig().keycloak?.realm}</span>). Vos droits viennent de vos rôles Keycloak
                (analyst, soc_manager, auditor, junior), appliqués par la politique du service.
              </p>
            </div>
          ) : null}
          {authConfig().mode !== "token" && keycloakError() ? (
            <p role="alert" className="rounded border border-attaque/40 bg-attaque/10 px-3 py-2 text-sm text-attaque-fg">
              Keycloak injoignable : {keycloakError()}
            </p>
          ) : null}

          {authConfig().mode !== "keycloak" ? (
            <>
              {authConfig().mode === "mixed" ? <div className="text-center text-xs text-muted-foreground">ou avec un jeton de service</div> : null}
              <div className="space-y-1.5">
                <Label htmlFor="token">Jeton d'accès</Label>
                <Input id="token" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} className="font-mono" autoFocus={authConfig().mode === "token"} />
                <p className="text-xs text-muted-foreground">
                  Délivré sur le serveur : <code className="font-mono">python -m scripts.create_token jdupont</code>. Vos droits viennent de{" "}
                  <code className="font-mono">config/analysts.yaml</code>.
                </p>
              </div>

              {error ? (
                <p role="alert" className="rounded border border-attaque/40 bg-attaque/10 px-3 py-2 text-sm text-attaque-fg">
                  {error}
                </p>
              ) : null}

              <Button type="submit" variant={keycloakEnabled() ? "outline" : "default"} className="w-full" disabled={pending}>
                <KeyRound /> {pending ? "Connexion…" : "Se connecter avec le jeton"}
              </Button>
            </>
          ) : null}

          <div className="rounded-md border px-3 py-2.5 text-xs text-muted-foreground">
            {health.data ? (
              <>
                Service en ligne · sources : <span className="font-medium text-foreground">{health.data.backend === "simulation" ? "laboratoire simulé" : "Wazuh réel"}</span> · LLM :{" "}
                <span className="font-medium text-foreground">{health.data.llm}</span> · politique v{health.data.policy_version} · authentification :{" "}
                <span className="font-medium text-foreground">{authConfig().mode}</span>
              </>
            ) : health.error ? (
              <span className="text-attaque-fg">{errorMessage(health.error)}</span>
            ) : (
              "Connexion au service…"
            )}
          </div>
        </form>
      </div>
    </div>
  );
}
