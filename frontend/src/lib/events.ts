import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import type { SSEEvent, SSEEventType } from "@/types/api";
import { backend } from "./backend";
import { refreshInvestigation, useMode } from "./queries";
import { useSettings } from "./settings";

export interface StreamState {
  /** polling = événements de l'agent lus toutes les 2 s ; off = investigation close */
  transport: "polling" | "off";
  events: number;
  last: SSEEvent | null;
}

/** Types d'événements du service (agent/graph.py, gateway/gateway.py, app/run_manager.py). */
function mapType(t: string): SSEEventType {
  switch (t) {
    case "plan":
    case "directive":
      return "plan_revised";
    case "step_start":
      return "step_started";
    case "tool_call":
    case "tool_result":
    case "tool_denied":
    case "tool_rejected":
    case "tool_error":
    case "injection_detected":
      return "tool_call";
    case "observation":
      return "evidence_added";
    case "qualified":
      return "hypothesis_updated";
    case "approval_pending":
      return "approval_requested";
    case "report_draft":
    case "validation":
      return "timeline_updated";
    case "run_end":
    case "run_error":
      return "completed";
    default:
      return "status_changed";
  }
}

/**
 * Suivi temps réel d'une investigation : GET /api/investigations/{id}/events?after=N
 * toutes les 2 s. Chaque lot d'événements rafraîchit tous les onglets.
 */
export function useInvestigationStream(id: string, active: boolean): StreamState {
  const qc = useQueryClient();
  const { mode } = useMode();
  const { session } = useSettings();
  const [state, setState] = useState<StreamState>({ transport: "off", events: 0, last: null });
  const counter = useRef(0);

  useEffect(() => {
    if (!active || !session) {
      setState((s) => ({ ...s, transport: "off" }));
      return;
    }
    let cancelled = false;
    setState((s) => ({ ...s, transport: "polling" }));
    let after = 0;
    let first = true;
    const tick = async () => {
      try {
        const evs = await backend.eventsAfter(id, after);
        const wasFirst = first;
        first = false;
        if (cancelled || !evs.length) return;
        after = Math.max(after, ...evs.map((e) => e.seq));
        const mapped = evs.map((e): SSEEvent => ({ type: mapType(e.type), data: e as Record<string, unknown> }));
        counter.current += mapped.length;
        setState((s) => ({ ...s, events: counter.current, last: mapped[mapped.length - 1] ?? s.last }));
        refreshInvestigation(qc, mode, id);
        // Pas de notification pour l'historique chargé à l'ouverture de la page.
        if (!wasFirst && mapped.some((e) => e.type === "approval_requested")) toast.warning("L'agent demande une approbation : action soumise à validation humaine.");
        if (!wasFirst && evs.some((e) => e.type === "injection_detected")) toast.error("Tentative d'injection détectée dans les données : contenu traité comme donnée.");
        if (!wasFirst && mapped.some((e) => e.type === "completed")) toast.success(`Investigation ${id} terminée.`);
      } catch {
        /* erreur transitoire : nouvel essai au prochain tour */
      }
    };
    void tick();
    const poll = setInterval(() => void tick(), 2000);
    return () => {
      cancelled = true;
      clearInterval(poll);
    };
  }, [id, active, mode, session, qc]);

  return state;
}
