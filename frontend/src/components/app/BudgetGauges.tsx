import type { Budget, BudgetItem } from "@/types/api";
import { fmtDuration } from "@/lib/labels";
import { cn } from "@/lib/utils";

function Gauge({ label, item, format }: { label: string; item: BudgetItem; format: (n: number) => string }) {
  const ratio = item.max > 0 ? item.used / item.max : 0;
  const pct = Math.min(100, Math.round(ratio * 100));
  const level = ratio >= 0.9 ? "critique" : ratio >= 0.75 ? "alerte" : "normal";
  const fill = level === "critique" ? "bg-attaque" : level === "alerte" ? "bg-collecte" : "bg-agent";
  const text = level === "critique" ? "text-attaque-fg" : level === "alerte" ? "text-collecte-fg" : "text-muted-foreground";
  return (
    <div className="min-w-0">
      <div className="flex items-baseline justify-between gap-2 text-xs">
        <span className="font-medium">{label}</span>
        <span className={cn("tabular font-mono", text)}>
          {format(item.used)} / {format(item.max)}
        </span>
      </div>
      <div
        className="mt-1.5 h-2 overflow-hidden rounded-full bg-muted"
        role="meter"
        aria-label={`${label} : ${pct} % du budget`}
        aria-valuenow={pct}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <div className={cn("h-full rounded-full transition-all duration-500", fill)} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

const int = (n: number) => n.toLocaleString("fr-FR");

/** Jauges de budget (GP-05) : orange à 75 %, rouge à 90 %. */
export function BudgetGauges({ budget }: { budget: Budget }) {
  return (
    <div className="grid grid-cols-2 gap-x-6 gap-y-3 lg:grid-cols-4">
      <Gauge label="Étapes" item={budget.steps} format={int} />
      <Gauge label="Appels d'outils" item={budget.tool_calls} format={int} />
      <Gauge label="Jetons" item={budget.tokens} format={(n) => (n >= 1000 ? `${Math.round(n / 1000)} k` : int(n))} />
      <Gauge label="Durée" item={budget.duration_s} format={fmtDuration} />
    </div>
  );
}
