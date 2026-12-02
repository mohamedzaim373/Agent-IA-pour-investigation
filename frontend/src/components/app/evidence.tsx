import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { Link } from "@tanstack/react-router";
import { FileSearch, ScrollText } from "lucide-react";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { useEvidence } from "@/lib/queries";
import { fmtDateTime } from "@/lib/labels";
import { cn } from "@/lib/utils";
import { CopyButton, ErrorState, Field, JsonBlock, LoadingRows } from "./common";
import { Pill } from "./badges";

type Target = { id: string; inv?: string };
const OpenCtx = createContext<(id: string, inv?: string) => void>(() => undefined);
/** Investigation courante : avec l'API réelle, les identifiants EV-001… sont propres à chaque investigation. */
const ScopeCtx = createContext<string | undefined>(undefined);

/** Fournit le tiroir de preuve à tous les composants enfants. */
export function EvidenceProvider({ children }: { children: ReactNode }) {
  const [target, setTarget] = useState<Target | null>(null);
  const open = useCallback((id: string, inv?: string) => setTarget(inv ? { id, inv } : { id }), []);
  return (
    <OpenCtx.Provider value={open}>
      {children}
      <EvidenceSheet target={target} onClose={() => setTarget(null)} />
    </OpenCtx.Provider>
  );
}

export function EvidenceScope({ investigationId, children }: { investigationId: string; children: ReactNode }) {
  return <ScopeCtx.Provider value={investigationId}>{children}</ScopeCtx.Provider>;
}

export function useOpenEvidence() {
  const open = useContext(OpenCtx);
  const scope = useContext(ScopeCtx);
  return useCallback((id: string) => open(id, scope), [open, scope]);
}

export function EvidenceChip({ id, className }: { id: string; className?: string }) {
  const open = useOpenEvidence();
  if (!id) return null;
  return (
    <button
      type="button"
      onClick={() => open(id)}
      className={cn(
        "inline-flex items-center gap-1 rounded border border-controle/40 bg-controle/10 px-1.5 py-0.5 font-mono text-[11px] text-controle-fg hover:bg-controle/20",
        className,
      )}
      title={`Ouvrir la preuve ${id}`}
    >
      <FileSearch className="size-3" />
      {id}
    </button>
  );
}

const REF = /(\[?EV-\d{3,4}(?:-\d{2})?\]?)/g;

/** Rend un texte en transformant les références EV-… (entre crochets ou non) en puces cliquables. */
export function RichRefs({ text }: { text: string }) {
  const parts = useMemo(() => text.split(REF), [text]);
  return (
    <>
      {parts.map((p, i) => {
        const m = p.match(/^\[?(EV-\d{3,4}(?:-\d{2})?)\]?$/);
        return m?.[1] ? <EvidenceChip key={i} id={m[1]} className="mx-0.5 align-baseline" /> : <span key={i}>{p}</span>;
      })}
    </>
  );
}

function EvidenceSheet({ target, onClose }: { target: Target | null; onClose: () => void }) {
  const q = useEvidence(target?.id ?? null, target?.inv);
  const d = q.data;
  return (
    <Sheet open={!!target} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2 font-mono">
            <FileSearch className="size-4 text-controle-fg" />
            {target?.id}
          </SheetTitle>
          <SheetDescription>Preuve collectée par la passerelle, horodatée et hachée. Le contenu est une donnée non fiable, affichée telle quelle.</SheetDescription>
        </SheetHeader>
        <div className="mt-5 space-y-4">
          {q.error ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : null}
          {q.isPending && target ? <LoadingRows rows={4} /> : null}
          {d ? (
            <>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Source">{d.source}</Field>
                <Field label="Observée le">{fmtDateTime(d.collected_at || undefined)}</Field>
                {d.tool ? (
                  <Field label="Outil">
                    <span className="font-mono">{d.tool}</span>
                  </Field>
                ) : null}
                {d.host ? (
                  <Field label="Hôte">
                    <span className="font-mono">{d.host}</span>
                  </Field>
                ) : null}
              </div>
              {d.summary ? <p className="text-sm">{d.summary}</p> : null}
              {d.flags?.length ? (
                <div className="flex flex-wrap gap-1">
                  {d.flags.map((f) => (
                    <Pill key={f} tone="attaque">
                      {f}
                    </Pill>
                  ))}
                </div>
              ) : null}
              <div>
                <div className="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Requête exacte</div>
                <JsonBlock value={d.query} maxHeight="10rem" />
              </div>
              <div>
                <div className="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Extrait brut</div>
                <JsonBlock value={d.excerpt} maxHeight="22rem" />
              </div>
              <div>
                <div className="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Empreinte SHA-256</div>
                <div className="flex items-start gap-2 rounded border bg-muted/50 p-2">
                  <code className="break-all font-mono text-xs">{d.sha256}</code>
                  <CopyButton value={d.sha256} label="Copier l'empreinte" />
                </div>
              </div>
              <div className="flex items-center justify-between rounded border px-3 py-2 text-sm">
                <span className="flex items-center gap-2">
                  <ScrollText className="size-4 text-muted-foreground" />
                  Entrée d'audit
                  <code className="font-mono text-xs">{d.audit_entry_id || "—"}</code>
                </span>
                {d.audit_entry_id ? (
                  <Link to="/audit" search={{ entry: d.audit_entry_id, ...(target?.inv ? { inv: target.inv } : {}) }} onClick={onClose} className="text-sm text-primary hover:underline">
                    Voir dans le journal
                  </Link>
                ) : null}
              </div>
            </>
          ) : null}
        </div>
      </SheetContent>
    </Sheet>
  );
}
