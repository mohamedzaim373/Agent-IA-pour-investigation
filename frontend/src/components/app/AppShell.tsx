import { useEffect, useState, type ReactNode } from "react";
import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import {
  Bell, ClipboardCheck, FlaskConical, Gauge, LogOut, Moon, ScrollText, Search, Settings, ShieldCheck, Siren, Sun,
  Library, Waypoints, Radar, Flame, Ticket, BarChart3, UserCog,
} from "lucide-react";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { ROLE_LABEL } from "@/lib/labels";
import { useApprovals, useConnectors, useHealth, usePipeline } from "@/lib/queries";
import { getSession, setTheme, useSettings } from "@/lib/settings";
import { accountUrl, logout } from "@/lib/auth";
import { useLiveStatus, useLiveStream } from "@/lib/live";
import { fmtAge } from "@/lib/labels";
import { cn } from "@/lib/utils";
import { ConnectorDot } from "./badges";
import { EvidenceProvider } from "./evidence";

const NAV = [
  {
    section: "Opérations",
    items: [
      { to: "/", label: "Centre d'opérations", icon: Radar },
      { to: "/incidents", label: "Incidents", icon: Flame, counter: "incidents" },
      { to: "/tickets", label: "Tickets SOC", icon: Ticket },
      { to: "/alerts", label: "Alertes Wazuh", icon: Siren },
      { to: "/investigations", label: "Investigations IA", icon: Search },
    ],
  },
  {
    section: "Analyse",
    items: [
      { to: "/correlation", label: "Corrélation", icon: Waypoints },
      { to: "/knowledge", label: "Base de connaissances", icon: Library },
      { to: "/metrics", label: "Indicateurs", icon: BarChart3 },
    ],
  },
  {
    section: "Gouvernance",
    items: [
      { to: "/approvals", label: "Approbations", icon: ClipboardCheck, counter: "approvals" },
      { to: "/audit", label: "Journal d'audit", icon: ScrollText },
      { to: "/policy", label: "Politique", icon: ShieldCheck },
      { to: "/evaluation", label: "Évaluation", icon: FlaskConical },
      { to: "/settings", label: "Paramètres", icon: Settings },
    ],
  },
] as const;

function Logo() {
  const health = useHealth();
  const h = health.data;
  // Sous-titre décrit d'après le service : source des alertes, modèle, outil de ticketing.
  const subtitle = h
    ? [h.backend === "simulation" ? "Laboratoire simulé" : "Wazuh", h.llm === "offline" ? "Agent à règles" : "Agent IA",
       h.ticketing === "glpi" ? "GLPI" : "Tickets internes"].join(" · ")
    : "…";
  return (
    <div className="flex items-center gap-3 px-4 pb-4 pt-5">
      <div className="relative grid size-9 shrink-0 place-items-center rounded-xl bg-sidebar-primary/15 text-sidebar-primary">
        <svg viewBox="0 0 32 32" className="size-6" aria-hidden>
          <path d="M16 3 5 7.5v7.2c0 6.9 4.7 12.3 11 13.8 6.3-1.5 11-6.9 11-13.8V7.5L16 3Z" fill="none" stroke="currentColor" strokeWidth="2" />
          <circle cx="16" cy="15" r="4.2" fill="none" stroke="currentColor" strokeWidth="2" />
          <path d="M16 6.5v3M16 20.5v3M7.5 15h3M21.5 15h3" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
        </svg>
      </div>
      <div className="leading-tight">
        <div className="font-display text-[15px] font-semibold text-sidebar-accent-foreground">SOC Investigator</div>
        <div className="text-[11px] text-sidebar-foreground/60">{subtitle}</div>
      </div>
    </div>
  );
}

function Sidebar() {
  const pending = useApprovals("en_attente");
  const pipeline = usePipeline();
  const counts: Record<string, number> = {
    approvals: pending.data?.length ?? 0,
    incidents: (pipeline.data?.incidents.by_status["collecting"] ?? 0) + (pipeline.data?.incidents.by_status["investigating"] ?? 0),
  };
  const path = useRouterState({ select: (s) => s.location.pathname });
  return (
    <aside className="no-print fixed inset-y-0 left-0 z-30 flex w-60 flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground">
      <Logo />
      <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-2" aria-label="Navigation principale">
        {NAV.map((group) => (
          <div key={group.section}>
            <div className="px-3 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-sidebar-foreground/45">{group.section}</div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const active = item.to === "/" ? path === "/" : path.startsWith(item.to);
                const Icon = item.icon;
                const n = "counter" in item ? counts[item.counter] ?? 0 : 0;
                return (
                  <Link
                    key={item.to}
                    to={item.to}
                    className={cn(
                      "group relative flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors",
                      active ? "bg-sidebar-accent font-medium text-sidebar-accent-foreground" : "hover:bg-sidebar-accent/50 hover:text-sidebar-accent-foreground",
                    )}
                    aria-current={active ? "page" : undefined}
                  >
                    {active ? <span className="absolute inset-y-1.5 left-0 w-[3px] rounded-r bg-sidebar-primary shadow-[0_0_12px_var(--sidebar-primary)]" /> : null}
                    <Icon className={cn("size-4", active ? "text-sidebar-primary" : "opacity-80")} />
                    <span className="flex-1">{item.label}</span>
                    {n > 0 ? (
                      <span
                        className={cn(
                          "tabular rounded-full px-1.5 text-[11px] font-semibold",
                          item.to === "/incidents" ? "bg-attaque/90 text-white" : "bg-collecte text-black/80",
                        )}
                        aria-label={`${n} en cours`}
                      >
                        {n}
                      </span>
                    ) : null}
                  </Link>
                );
              })}
            </div>
          </div>
        ))}
      </nav>
      <div className="m-3 rounded-lg border border-sidebar-border bg-sidebar-accent/40 px-3 py-2.5 text-[11px] leading-relaxed text-sidebar-foreground/70">
        <div className="flex items-center gap-1.5 font-medium text-sidebar-accent-foreground">
          <Gauge className="size-3.5 text-sidebar-primary" /> Chaîne automatique
        </div>
        L'agent enquête et ouvre les tickets ; les actions de réponse restent votre décision.
      </div>
    </aside>
  );
}

function Header() {
  const { session, theme } = useSettings();
  const navigate = useNavigate();
  const connectors = useConnectors();
  const health = useHealth();
  const list = connectors.data ?? [];
  const worst = list.some((c) => c.status === "hors_ligne") ? "hors_ligne" : list.some((c) => c.status === "degrade") ? "degrade" : "ok";
  const pending = useApprovals("en_attente");
  return (
    <header className="no-print sticky top-0 z-20 flex h-14 items-center gap-4 border-b border-border/60 bg-background/70 px-6 backdrop-blur-xl">
      <PipelineChip />
      <LiveChip />
      <TooltipProvider delayDuration={200}>
        <Tooltip>
          <TooltipTrigger asChild>
            <Link to="/settings" className="flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md px-2 py-1 text-xs text-muted-foreground hover:bg-accent">
              {connectors.isPending ? <span className="size-2 animate-pulse rounded-full bg-muted-foreground" /> : connectors.error ? <ConnectorDot status="hors_ligne" /> : <ConnectorDot status={worst} />}
              Connecteurs
            </Link>
          </TooltipTrigger>
          <TooltipContent side="bottom" className="text-xs">
            {connectors.error
              ? "API injoignable"
              : list.map((c) => (
                  <div key={c.name} className="flex items-center gap-2">
                    <ConnectorDot status={c.status} /> {c.name} · {c.status === "ok" ? `${Math.round(c.latency_ms)} ms` : c.detail}
                  </div>
                ))}
          </TooltipContent>
        </Tooltip>
      </TooltipProvider>

      {health.data ? (
        <span className="hidden max-w-[22rem] truncate whitespace-nowrap rounded border px-2 py-0.5 font-mono text-[11px] text-muted-foreground xl:inline" title="Sources de données et modèle de langage du service">
          {health.data.backend === "simulation" ? "laboratoire simulé" : "Wazuh réel"} · LLM {health.data.llm_label ?? health.data.llm}
        </span>
      ) : null}

      <div className="ml-auto flex items-center gap-4">
        {(pending.data?.length ?? 0) > 0 ? (
          <Link to="/approvals" className="relative inline-flex items-center text-muted-foreground hover:text-foreground" aria-label="Approbations en attente">
            <Bell className="size-4" />
            <span className="absolute -right-1.5 -top-1.5 size-2 rounded-full bg-collecte" />
          </Link>
        ) : null}
        <button
          type="button"
          onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
          className="inline-flex size-8 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground"
          aria-label={theme === "dark" ? "Passer au thème clair" : "Passer au thème sombre"}
        >
          {theme === "dark" ? <Sun className="size-4" /> : <Moon className="size-4" />}
        </button>
        {session ? (
          <div className="flex items-center gap-3 border-l pl-4">
            <div className="max-w-[11rem] text-right leading-tight">
              <div className="truncate whitespace-nowrap text-sm font-medium" title={session.user.name}>{session.user.name}</div>
              <div className="text-[11px] text-muted-foreground">
                {ROLE_LABEL[session.user.role]}
              </div>
            </div>
            {session.provider === "keycloak" && accountUrl() ? (
              <a
                href={accountUrl() ?? "#"}
                target="_blank"
                rel="noreferrer"
                className="inline-flex size-8 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground"
                title="Mon compte Keycloak : mot de passe, double authentification, sessions"
                aria-label="Mon compte"
              >
                <UserCog className="size-4" />
              </a>
            ) : null}
            <button
              type="button"
              onClick={() => {
                void logout().then(() => navigate({ to: "/login" }));
              }}
              className="inline-flex size-8 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground"
              aria-label="Se déconnecter"
              title="Se déconnecter"
            >
              <LogOut className="size-4" />
            </button>
          </div>
        ) : null}
      </div>
    </header>
  );
}

/** Pastille temps réel : état de la chaîne alertes -> incidents -> investigation -> ticket. */
function PipelineChip() {
  const p = usePipeline();
  const d = p.data;
  const collecting = d?.incidents.by_status["collecting"] ?? 0;
  const investigating = d?.incidents.by_status["investigating"] ?? 0;
  const on = !!d?.config.enabled;
  return (
    <Link to="/" className="flex shrink-0 items-center gap-2 whitespace-nowrap rounded-full border border-border/70 bg-card/60 px-3 py-1 text-xs hover:border-primary/50"
      title={d ? `${collecting} incident(s) en regroupement, ${investigating} en investigation` : undefined}>
      <span className={cn("live-dot size-2 rounded-full", on ? "bg-controle text-controle" : "bg-muted-foreground text-muted-foreground")} />
      <span className="font-medium">{!d ? "Chaîne…" : on ? "Chaîne active" : "Chaîne en pause"}</span>
      {d ? (
        <span className="tabular hidden text-muted-foreground 2xl:inline">
          · {collecting} en regroupement · {investigating} en investigation
        </span>
      ) : null}
    </Link>
  );
}

/** Applique le thème sur <html> (sombre par défaut). */
export function ThemeSync() {
  const { theme } = useSettings();
  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);
  return null;
}

/** Coquille applicative : redirige vers /login sans session, sinon barre latérale + en-tête. */
/** État du flux temps réel (Server-Sent Events) : connecté, connexion, coupé. */
function LiveChip() {
  const live = useLiveStatus();
  const meta = {
    live: { dot: "bg-controle text-controle live-dot", label: "Temps réel" },
    connecting: { dot: "bg-collecte animate-pulse", label: "Connexion…" },
    offline: { dot: "bg-attaque", label: "Temps réel coupé" },
  }[live.status];
  const title = live.status === "live"
    ? `Flux temps réel connecté · ${live.received} changement(s) reçu(s)${live.lastAt ? ` · dernier ${fmtAge(live.lastAt)}` : ""}`
    : live.status === "offline" ? "Flux interrompu : reconnexion automatique, relecture toutes les 10 s en attendant" : "Ouverture du flux temps réel";
  return (
    <span className="flex shrink-0 items-center gap-1.5 whitespace-nowrap text-xs text-muted-foreground" title={title} data-live={live.status}>
      <span className={cn("size-2 rounded-full", meta.dot)} />
      {meta.label}
    </span>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const path = useRouterState({ select: (s) => s.location.pathname });
  const navigate = useNavigate();
  const { session } = useSettings();
  useLiveStream();
  const [ready, setReady] = useState(false);

  useEffect(() => {
    setReady(true);
    if (path !== "/login" && !getSession()) void navigate({ to: "/login" });
  }, [path, navigate, session]);

  if (path === "/login") return <>{children}</>;
  if (!ready || !session) {
    return (
      <div className="ops-bg flex min-h-screen items-center justify-center gap-3 text-sm text-muted-foreground">
        <span className="live-dot size-2 rounded-full bg-primary text-primary" /> Chargement de la session…
      </div>
    );
  }
  return (
    <EvidenceProvider>
      <div className="ops-bg min-h-screen">
        <Sidebar />
        <div className="pl-60">
          <Header />
          <main className="mx-auto max-w-[1600px] px-6 py-6">{children}</main>
        </div>
      </div>
    </EvidenceProvider>
  );
}
