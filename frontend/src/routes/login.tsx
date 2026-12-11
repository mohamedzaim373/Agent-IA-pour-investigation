import { useState, type FormEvent, type KeyboardEvent } from "react";
import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { ArrowRight, Eye, EyeOff, KeyRound, Lock, Mail, ShieldCheck, TriangleAlert } from "lucide-react";
import { api, errorMessage } from "@/lib/api";
import { authConfig, loginWithPassword, serviceReachable } from "@/lib/auth";
import { useHealth } from "@/lib/queries";
import { setSession } from "@/lib/settings";
import { cn } from "@/lib/utils";
import type { Health } from "@/types/api";

export const Route = createFileRoute("/login")({
  head: () => ({ meta: [{ title: "Connexion · SOC Investigator" }] }),
  component: LoginPage,
});

/** Radar animé : les alertes Wazuh apparaissent, se relient en incident puis l'agent les prend en charge. */
function Radar() {
  const blips = [
    { x: 118, y: 92, d: "0s", c: "var(--color-attaque)" },
    { x: 214, y: 150, d: "1.4s", c: "var(--color-collecte)" },
    { x: 92, y: 206, d: "2.6s", c: "var(--color-attaque)" },
    { x: 238, y: 236, d: "3.8s", c: "var(--color-ti)" },
    { x: 170, y: 64, d: "4.6s", c: "var(--color-collecte)" },
  ];
  return (
    <svg viewBox="0 0 320 320" className="h-full w-full" aria-hidden>
      <defs>
        <radialGradient id="r-bg" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="oklch(0.78 0.14 210 / 0.18)" />
          <stop offset="100%" stopColor="oklch(0.78 0.14 210 / 0)" />
        </radialGradient>
        <linearGradient id="r-sweep" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor="oklch(0.78 0.14 210 / 0)" />
          <stop offset="100%" stopColor="oklch(0.78 0.14 210 / 0.55)" />
        </linearGradient>
      </defs>
      <circle cx="160" cy="160" r="150" fill="url(#r-bg)" />
      {[150, 112, 74, 36].map((r) => (
        <circle key={r} cx="160" cy="160" r={r} fill="none" stroke="oklch(0.78 0.14 210 / 0.22)" strokeWidth="1" />
      ))}
      <line x1="10" y1="160" x2="310" y2="160" stroke="oklch(0.78 0.14 210 / 0.12)" />
      <line x1="160" y1="10" x2="160" y2="310" stroke="oklch(0.78 0.14 210 / 0.12)" />
      <g className="radar-sweep">
        <path d="M160 160 L310 160 A150 150 0 0 0 266 54 Z" fill="url(#r-sweep)" opacity="0.6" />
      </g>
      <path d="M118 92 L214 150 L92 206 M214 150 L238 236" fill="none" stroke="oklch(0.78 0.14 210 / 0.5)" strokeWidth="1.2" className="flow-line" />
      {blips.map((b) => (
        <g key={`${b.x}-${b.y}`}>
          <circle cx={b.x} cy={b.y} r="4" fill={b.c}>
            <animate attributeName="opacity" values="0;1;1;0.35" keyTimes="0;0.1;0.6;1" dur="6s" begin={b.d} repeatCount="indefinite" />
          </circle>
          <circle cx={b.x} cy={b.y} r="4" fill="none" stroke={b.c} strokeWidth="1.5">
            <animate attributeName="r" values="4;16" dur="2s" begin={b.d} repeatCount="indefinite" />
            <animate attributeName="opacity" values="0.8;0" dur="2s" begin={b.d} repeatCount="indefinite" />
          </circle>
        </g>
      ))}
      <circle cx="160" cy="160" r="5" fill="var(--color-primary)" />
    </svg>
  );
}

/** Étapes de la chaîne, décrites d'après la configuration réelle du service (GET /api/health). */
function flowOf(h: Health | undefined) {
  if (!h) return [];
  const p = h.pipeline;
  const src = p?.sources.includes("indexeur") ? "webhook + lecture de l'indexeur" : "webhook de l'intégration Wazuh";
  return [
    { k: "01", t: h.backend === "simulation" ? "Alertes Wazuh (laboratoire simulé)" : "Alertes Wazuh", d: `reçues en direct (${src})${p ? `, niveau ≥ ${p.min_level}` : ""}` },
    { k: "02", t: "Incident corrélé", d: p ? `même hôte, IP ou compte dans une fenêtre de ${p.window_min} min` : "même hôte, IP ou compte" },
    { k: "03", t: "Investigation IA", d: `${h.llm_label ?? h.llm} + ${(h.knowledge_sources ?? []).join(", ") || "MITRE ATT&CK"}` },
    { k: "04", t: "Ticket SOC", d: h.ticketing === "glpi" ? "ouvert dans GLPI avec verdict et preuves" : "ouvert dans l'application avec verdict et preuves" },
  ];
}

function LoginPage() {
  const navigate = useNavigate();
  const health = useHealth();
  const cfg = authConfig();
  const tokenMode = cfg.login === "token";
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [token, setToken] = useState("");
  const [show, setShow] = useState(false);
  const [caps, setCaps] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (tokenMode ? !token.trim() : !email.trim() || !password) {
      setError(tokenMode ? "Jeton de service requis." : "Saisissez votre e-mail et votre mot de passe.");
      return;
    }
    setPending(true);
    try {
      if (tokenMode) {
        const res = await api.login(token.trim());
        setSession({ token: res.access_token, user: res.user, provider: "token" });
      } else {
        await loginWithPassword(email.trim(), password);
      }
      void navigate({ to: "/" });
    } catch (err) {
      setError(errorMessage(err));
      setPassword("");
    } finally {
      setPending(false);
    }
  }

  const onKey = (e: KeyboardEvent<HTMLInputElement>) => setCaps(e.getModifierState?.("CapsLock") ?? false);

  return (
    <div className="ops-bg relative min-h-screen overflow-hidden">
      <div className="pointer-events-none absolute -left-40 top-1/3 size-[520px] rounded-full bg-primary/10 blur-3xl" />
      <div className="pointer-events-none absolute -right-32 -top-32 size-[460px] rounded-full bg-ti/15 blur-3xl" />

      <div className="relative mx-auto grid min-h-screen max-w-7xl items-center gap-10 px-6 py-10 lg:grid-cols-[1.15fr_1fr]">
        {/* Présentation */}
        <section className="hidden lg:block">
          <div className="flex items-center gap-3">
            <div className="grid size-11 place-items-center rounded-xl bg-primary/15 text-primary glow-ring">
              <ShieldCheck className="size-6" />
            </div>
            <div>
              <div className="font-display text-lg font-semibold">SOC Investigator</div>
              <div className="text-xs text-muted-foreground">Centre d'opérations · agent IA</div>
            </div>
          </div>

          <h1 className="font-display mt-10 max-w-xl text-5xl font-bold leading-[1.05]">
            Chaque alerte devient <span className="text-gradient">un incident investigué</span>.
          </h1>
          <p className="mt-5 max-w-lg text-muted-foreground">
            Les alertes Wazuh sont corrélées automatiquement, l'agent IA enquête sur l'incident entier et ouvre le ticket SOC. Vous validez les
            décisions, l'agent fait le reste.
          </p>

          <div className="mt-10 grid max-w-xl grid-cols-[180px_1fr] items-center gap-8">
            <div className="float-slow aspect-square">
              <Radar />
            </div>
            <ol className="space-y-3">
              {flowOf(health.data).map((f, i) => (
                <li key={f.k} className="enter-up flex gap-3" style={{ animationDelay: `${i * 90}ms` }}>
                  <span className="font-display tabular text-sm font-semibold text-primary">{f.k}</span>
                  <div>
                    <div className="text-sm font-medium">{f.t}</div>
                    <div className="text-xs text-muted-foreground">{f.d}</div>
                  </div>
                </li>
              ))}
            </ol>
          </div>
        </section>

        {/* Formulaire */}
        <section className="mx-auto w-full max-w-md">
          <form onSubmit={submit} className="glass glass-edge space-y-6 p-8" noValidate>
            <div>
              <div className="mb-6 flex items-center gap-2 lg:hidden">
                <ShieldCheck className="size-5 text-primary" />
                <span className="font-display font-semibold">SOC Investigator</span>
              </div>
              <h2 className="font-display text-2xl font-semibold">Connexion</h2>
              <p className="mt-1 text-sm text-muted-foreground">
                {tokenMode ? "Mode jeton de service (tests automatisés)." : "Identifiez-vous avec votre compte SOC."}
              </p>
            </div>

            {tokenMode ? (
              <Field label="Jeton de service" htmlFor="token" icon={<KeyRound className="size-4" />}>
                <input id="token" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} className="font-mono" autoFocus />
              </Field>
            ) : (
              <>
                <Field label="Adresse e-mail" htmlFor="email" icon={<Mail className="size-4" />}>
                  <input
                    id="email"
                    type="email"
                    inputMode="email"
                    autoComplete="username"
                    placeholder="prenom.nom@entreprise.ma"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    autoFocus
                  />
                </Field>
                <Field
                  label="Mot de passe"
                  htmlFor="password"
                  icon={<Lock className="size-4" />}
                  trailing={
                    <button
                      type="button"
                      onClick={() => setShow((v) => !v)}
                      className="grid size-8 place-items-center rounded-md text-muted-foreground hover:text-foreground"
                      aria-label={show ? "Masquer le mot de passe" : "Afficher le mot de passe"}
                    >
                      {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                    </button>
                  }
                >
                  <input
                    id="password"
                    type={show ? "text" : "password"}
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    onKeyUp={onKey}
                    onKeyDown={onKey}
                  />
                </Field>
                {caps ? (
                  <p className="-mt-3 flex items-center gap-1.5 text-xs text-collecte-fg">
                    <TriangleAlert className="size-3.5" /> Verrouillage des majuscules activé
                  </p>
                ) : null}
              </>
            )}

            {error ? (
              <p role="alert" className="enter-up rounded-lg border border-attaque/40 bg-attaque/10 px-3 py-2.5 text-sm text-attaque-fg">
                {error}
              </p>
            ) : null}

            <button
              type="submit"
              disabled={pending}
              className={cn(
                "group relative flex h-11 w-full items-center justify-center gap-2 overflow-hidden rounded-lg bg-primary font-medium text-primary-foreground transition",
                "hover:brightness-110 disabled:opacity-60",
              )}
            >
              <span className="absolute inset-0 -translate-x-full bg-gradient-to-r from-transparent via-white/25 to-transparent transition-transform duration-700 group-hover:translate-x-full" />
              {pending ? "Vérification…" : "Se connecter"}
              {!pending ? <ArrowRight className="size-4 transition-transform group-hover:translate-x-0.5" /> : null}
            </button>

            {!tokenMode ? (
              <p className="text-center text-xs text-muted-foreground">
                Identifiants vérifiés par <span className="font-medium text-foreground">Keycloak</span>
                {cfg.keycloak ? (
                  <>
                    {" "}
                    (realm <span className="font-mono">{cfg.keycloak.realm}</span>)
                  </>
                ) : null}
                . Mot de passe oublié : contactez l'administrateur du SOC.
              </p>
            ) : null}
          </form>

          <div className="mt-4 flex items-center justify-center gap-2 text-xs text-muted-foreground">
            {health.data ? (
              <>
                <span className="live-dot size-2 rounded-full bg-controle text-controle" />
                Service en ligne · {health.data.backend === "simulation" ? "laboratoire simulé" : "Wazuh connecté"} · LLM {health.data.llm_label ?? health.data.llm}
              </>
            ) : health.error || !serviceReachable() ? (
              <span className="text-attaque-fg">Service injoignable : {health.error ? errorMessage(health.error) : "API hors ligne"}</span>
            ) : (
              "Connexion au service…"
            )}
          </div>
        </section>
      </div>
    </div>
  );
}

function Field({ label, htmlFor, icon, trailing, children }: { label: string; htmlFor: string; icon: React.ReactNode; trailing?: React.ReactNode; children: React.ReactElement }) {
  return (
    <div className="space-y-1.5">
      <label htmlFor={htmlFor} className="text-sm font-medium">
        {label}
      </label>
      <div className="flex h-11 items-center gap-2 rounded-lg border border-input bg-background/60 px-3 transition focus-within:border-primary focus-within:ring-2 focus-within:ring-primary/30 [&_input]:h-full [&_input]:w-full [&_input]:bg-transparent [&_input]:text-sm [&_input]:outline-none [&_input]:placeholder:text-muted-foreground/60">
        <span className="text-muted-foreground">{icon}</span>
        {children}
        {trailing}
      </div>
    </div>
  );
}
