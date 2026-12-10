import { useState, type ReactNode } from "react";
import { AlertOctagon, Check, Copy, Inbox, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { errorMessage } from "@/lib/api";
import { cn } from "@/lib/utils";

export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="font-display text-2xl font-semibold">{title}</h1>
        {description ? <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function Panel({ title, actions, children, className, bodyClassName }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClassName?: string }) {
  return (
    <section className={cn("glass text-card-foreground", className)}>
      {title ? (
        <header className="flex items-center justify-between gap-2 border-b border-border/60 px-4 py-3">
          <h2 className="font-display text-sm font-semibold">{title}</h2>
          {actions}
        </header>
      ) : null}
      <div className={cn("p-4", bodyClassName)}>{children}</div>
    </section>
  );
}

export function StatCard({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: ReactNode; tone?: "attaque" | "collecte" | "controle" | "agent" | "ti" }) {
  const bar: Record<string, string> = { attaque: "bg-attaque", collecte: "bg-collecte", controle: "bg-controle", agent: "bg-agent", ti: "bg-ti" };
  return (
    <div className="glass relative overflow-hidden px-4 py-3">
      {tone ? <span className={cn("absolute -right-6 -top-6 size-16 rounded-full opacity-25 blur-2xl", bar[tone])} aria-hidden /> : null}
      {tone ? <span className={cn("absolute inset-y-3 left-0 w-[3px] rounded-r", bar[tone])} aria-hidden /> : null}
      <div className="text-xs font-medium text-muted-foreground">{label}</div>
      <div className="font-display tabular mt-1 text-2xl font-semibold">{value}</div>
      {hint ? <div className="mt-0.5 text-xs text-muted-foreground">{hint}</div> : null}
    </div>
  );
}

export function EmptyState({ title, children, icon }: { title: string; children?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-border/80 px-6 py-10 text-center">
      <div className="text-muted-foreground">{icon ?? <Inbox className="size-6" />}</div>
      <div className="text-sm font-medium">{title}</div>
      {children ? <div className="max-w-md text-sm text-muted-foreground">{children}</div> : null}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex flex-col items-start gap-3 rounded-md border border-attaque/40 bg-attaque/10 px-4 py-3 text-sm">
      <div className="flex items-center gap-2 font-medium text-attaque-fg">
        <AlertOctagon className="size-4" />
        Chargement impossible
      </div>
      <p className="text-foreground/90">{errorMessage(error)}</p>
      {onRetry ? (
        <Button size="sm" variant="outline" onClick={onRetry}>
          <RefreshCw /> Réessayer
        </Button>
      ) : null}
    </div>
  );
}

export function LoadingRows({ rows = 5, className }: { rows?: number; className?: string }) {
  return (
    <div className={cn("space-y-2", className)} aria-busy="true" aria-label="Chargement">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-8 w-full" />
      ))}
    </div>
  );
}

/** Affiche le résultat d'une requête : squelette, erreur, ou contenu. */
export function QueryView<T>({ q, children, rows }: { q: { data: T | undefined; isPending: boolean; error: unknown; refetch: () => unknown }; children: (data: T) => ReactNode; rows?: number }) {
  if (q.error) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (q.isPending || q.data === undefined) return <LoadingRows rows={rows ?? 5} />;
  return <>{children(q.data)}</>;
}

export function CopyButton({ value, label = "Copier" }: { value: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="inline-flex size-5 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground"
      aria-label={label}
      title={label}
      onClick={(e) => {
        e.stopPropagation();
        void navigator.clipboard?.writeText(value).then(() => {
          setDone(true);
          setTimeout(() => setDone(false), 1200);
        });
      }}
    >
      {done ? <Check className="size-3 text-controle-fg" /> : <Copy className="size-3" />}
    </button>
  );
}

/** Empreinte tronquée en monospace, copiable au clic. */
export function HashText({ value, size = 10, className }: { value: string; size?: number; className?: string }) {
  if (!value) return <span className="text-muted-foreground">—</span>;
  return (
    <span className={cn("inline-flex items-center gap-1 font-mono text-xs", className)} title={value}>
      {value.length > size ? `${value.slice(0, size)}…` : value}
      <CopyButton value={value} label="Copier l'empreinte complète" />
    </span>
  );
}

/**
 * Données non fiables (journaux, TI, JSON brut) : toujours rendues comme texte
 * en monospace, jamais interprétées comme HTML.
 */
export function JsonBlock({ value, className, maxHeight = "20rem" }: { value: unknown; className?: string; maxHeight?: string }) {
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  return (
    <pre className={cn("overflow-auto whitespace-pre-wrap break-all rounded border bg-muted/50 p-3 font-mono text-xs leading-relaxed", className)} style={{ maxHeight }}>
      {text}
    </pre>
  );
}

export function ConfidenceBar({ value, tone = "agent", className }: { value: number; tone?: "agent" | "controle" | "attaque" | "collecte" | "neutral"; className?: string }) {
  const pctValue = Math.round(Math.max(0, Math.min(1, value)) * 100);
  const fill: Record<string, string> = { agent: "bg-agent", controle: "bg-controle", attaque: "bg-attaque", collecte: "bg-collecte", neutral: "bg-muted-foreground" };
  return (
    <div className={cn("flex items-center gap-2", className)}>
      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted" role="meter" aria-valuenow={pctValue} aria-valuemin={0} aria-valuemax={100} aria-label="Niveau de confiance">
        <div className={cn("h-full rounded-full transition-all", fill[tone])} style={{ width: `${pctValue}%` }} />
      </div>
      <span className="tabular w-9 text-right font-mono text-[11px] text-muted-foreground">{pctValue} %</span>
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <div className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">{label}</div>
      <div className="mt-0.5 truncate text-sm">{children}</div>
    </div>
  );
}
