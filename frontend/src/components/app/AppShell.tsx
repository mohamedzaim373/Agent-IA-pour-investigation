import { useEffect, useState, type ReactNode } from "react";
import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import {
  Bell, ClipboardCheck, FlaskConical, Gauge, LogOut, Moon, ScrollText, Search, Settings, ShieldCheck, Siren, Sun,
  Library, Waypoints,
} from "lucide-react";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { ROLE_LABEL } from "@/lib/labels";
import { useApprovals, useConnectors, useHealth } from "@/lib/queries";
import { getSession, setTheme, useSettings } from "@/lib/settings";
import { accountUrl, logout } from "@/lib/auth";
import { cn } from "@/lib/utils";
import { ConnectorDot } from "./badges";
import { EvidenceProvider } from "./evidence";

const NAV = [
  { to: "/", label: "Tableau de bord", icon: Gauge },
  { to: "/alerts", label: "Alertes", icon: Siren },
  { to: "/investigations", label: "Investigations", icon: Search },
  { to: "/correlation", label: "Corrélation", icon: Waypoints },
  { to: "/knowledge", label: "Base de connaissances", icon: Library },
  { to: "/approvals", label: "Approbations", icon: ClipboardCheck, badge: true },
  { to: "/audit", label: "Journal d'audit", icon: ScrollText },
  { to: "/policy", label: "Politique", icon: ShieldCheck },
  { to: "/evaluation", label: "Évaluation", icon: FlaskConical },
  { to: "/settings", label: "Paramètres", icon: Settings },
] as const;

function Logo() {
  return (
    <div className="flex items-center gap-2.5 px-4 py-4">
      <svg viewBox="0 0 32 32" className="size-7 shrink-0" aria-hidden>
        <path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7L16 2Z" fill="oklch(0.529 0.129 248.8)" />
        <circle cx="14.5" cy="14.5" r="5" fill="none" stroke="white" strokeWidth="2.2" />
        <path d="m18.2 18.2 4.3 4.3" stroke="white" strokeWidth="2.4" strokeLinecap="round" />
      </svg>
      <div className="leading-tight">
        <div className="text-sm font-semibold text-sidebar-accent-foreground">SOC Investigator</div>
        <div className="text-[11px] text-sidebar-foreground/70">Agent IA d'investigation</div>
      </div>
    </div>
  );
}

function Sidebar() {
  const pending = useApprovals("en_attente");
  const count = pending.data?.length ?? 0;
  const path = useRouterState({ select: (s) => s.location.pathname });
  return (
    <aside className="no-print fixed inset-y-0 left-0 z-30 flex w-56 flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground">
      <Logo />
      <nav className="flex-1 space-y-0.5 px-2 py-2" aria-label="Navigation principale">
        {NAV.map((item) => {
          const active = item.to === "/" ? path === "/" : path.startsWith(item.to);
          const Icon = item.icon;
          return (
            <Link
              key={item.to}
              to={item.to}
              className={cn(
                "flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors",
                active ? "bg-sidebar-accent font-medium text-sidebar-accent-foreground" : "hover:bg-sidebar-accent/60 hover:text-sidebar-accent-foreground",
              )}
              aria-current={active ? "page" : undefined}
            >
              <Icon className="size-4" />
              <span className="flex-1">{item.label}</span>
              {"badge" in item && count > 0 ? (
                <span className="tabular rounded-full bg-collecte px-1.5 text-[11px] font-semibold text-white" aria-label={`${count} en attente`}>
                  {count}
                </span>
              ) : null}
            </Link>
          );
        })}
      </nav>
      <div className="border-t border-sidebar-border px-4 py-3 text-[11px] leading-relaxed text-sidebar-foreground/70">
        La passerelle décide, jamais le LLM.
        <br />
        ENSA Béni Mellal · 2026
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
    <header className="no-print sticky top-0 z-20 flex h-14 items-center gap-4 border-b bg-background/95 px-6 backdrop-blur">
      <TooltipProvider delayDuration={200}>
        <Tooltip>
          <TooltipTrigger asChild>
            <Link to="/settings" className="flex items-center gap-2 rounded-md px-2 py-1 text-xs text-muted-foreground hover:bg-accent">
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
        <span className="rounded border px-2 py-0.5 font-mono text-[11px] text-muted-foreground" title="Sources de données et modèle de langage du service">
          sources : {health.data.backend === "simulation" ? "laboratoire simulé" : "Wazuh réel"} · LLM : {health.data.llm}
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
            <div className="text-right leading-tight">
              <div className="text-sm font-medium">{session.user.name}</div>
              <div className="text-[11px] text-muted-foreground">
                {ROLE_LABEL[session.user.role]}
                {session.provider === "keycloak" ? " · Keycloak" : ""}
              </div>
            </div>
            {session.provider === "keycloak" && accountUrl() ? (
              <a
                href={accountUrl() ?? "#"}
                target="_blank"
                rel="noreferrer"
                className="text-[11px] text-muted-foreground hover:text-foreground hover:underline"
                title="Compte Keycloak : mot de passe, double authentification, sessions"
              >
                Mon compte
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

/** Applique le thème sur <html> (sombre par défaut). */
export function ThemeSync() {
  const { theme } = useSettings();
  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);
  return null;
}

/** Coquille applicative : redirige vers /login sans session, sinon barre latérale + en-tête. */
export function AppShell({ children }: { children: ReactNode }) {
  const path = useRouterState({ select: (s) => s.location.pathname });
  const navigate = useNavigate();
  const { session } = useSettings();
  const [ready, setReady] = useState(false);

  useEffect(() => {
    setReady(true);
    if (path !== "/login" && !getSession()) void navigate({ to: "/login" });
  }, [path, navigate, session]);

  if (path === "/login") return <>{children}</>;
  if (!ready || !session) {
    return <div className="flex min-h-screen items-center justify-center text-sm text-muted-foreground">Chargement…</div>;
  }
  return (
    <EvidenceProvider>
      <Sidebar />
      <div className="pl-56">
        <Header />
        <main className="mx-auto max-w-[1600px] px-6 py-6">{children}</main>
      </div>
    </EvidenceProvider>
  );
}
