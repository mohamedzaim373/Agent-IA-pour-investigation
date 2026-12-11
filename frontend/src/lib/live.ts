/**
 * Temps réel : une seule connexion Server-Sent Events (GET /api/stream) pour toute l'application.
 *
 * Le service pousse l'identifiant de chaque objet modifié (alerte, incident, ticket, investigation,
 * approbation, entrée d'audit, campagne, index) ; l'interface relit uniquement les requêtes concernées.
 * Aucune interrogation périodique tant que le flux est connecté ; si la connexion tombe, les écrans
 * reviennent provisoirement à une relecture toutes les 10 s, et tout est relu à la reconnexion.
 */
import { useEffect, useSyncExternalStore } from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import type { PipelineEvent } from "@/types/api";
import { openStream } from "./backend";
import { useSettings } from "./settings";

export interface LiveChange {
  seq: number;
  at: string;
  topics: string[];
  source: "audit" | "pipeline" | "run" | "evaluation" | "kb";
  type?: string;
  investigation_id?: string | null;
  event?: PipelineEvent;
  [k: string]: unknown;
}

export type LiveStatus = "connecting" | "live" | "offline";

// --- état de la connexion (lu par l'en-tête et par les requêtes) -------------------------
let status = "connecting" as LiveStatus;
let lastAt: string | null = null;
let received = 0;
const statusListeners = new Set<() => void>();
function setStatus(s: LiveStatus) {
  if (s === status) return;
  status = s;
  statusListeners.forEach((l) => l());
}
let snap: { status: LiveStatus; lastAt: string | null; received: number } = { status, lastAt, received };
export function useLiveStatus() {
  return useSyncExternalStore(
    (l) => (statusListeners.add(l), () => statusListeners.delete(l)),
    () => (snap.status === status && snap.lastAt === lastAt && snap.received === received ? snap : (snap = { status, lastAt, received })),
  );
}
/** Pour `refetchInterval` : aucune relecture périodique tant que le flux est connecté. */
export const liveFallback = (ms = 10_000) => () => (status === "live" ? false : ms);

// --- abonnements (flux de la chaîne, suivi d'une investigation, notifications) ------------
const subscribers = new Set<(c: LiveChange) => void>();
const reconnectSubscribers = new Set<() => void>();
export function onLive(fn: (c: LiveChange) => void) {
  subscribers.add(fn);
  return () => void subscribers.delete(fn);
}
/** Appelé après une reconnexion : les abonnés relisent ce qu'ils ont pu manquer. */
export function onLiveReconnect(fn: () => void) {
  reconnectSubscribers.add(fn);
  return () => void reconnectSubscribers.delete(fn);
}

// --- sujets → requêtes à relire --------------------------------------------------------------
const TOPIC_KEYS: Record<string, string[]> = {
  alerts: ["alerts", "stats", "alert-context"],
  approvals: ["approvals", "stats"],
  audit: ["audit"],
  investigation: ["investigations", "stats"],
  incidents: ["incidents", "incident", "pipeline", "stats"],
  pipeline: ["pipeline"],
  tickets: ["tickets", "incident"],
  evaluations: ["evaluations"],
  kb: ["kb-stats"],
  stats: ["stats"],
};

function makeFlusher(qc: QueryClient, mode: string) {
  const pending = new Set<string>();
  const invs = new Set<string>();
  let timer: ReturnType<typeof setTimeout> | null = null;
  const flush = () => {
    timer = null;
    for (const k of pending) void qc.invalidateQueries({ queryKey: [mode, k] });
    for (const id of invs) void qc.invalidateQueries({ queryKey: [mode, "inv", id] });
    pending.clear();
    invs.clear();
  };
  return (c: LiveChange) => {
    for (const t of c.topics) for (const k of TOPIC_KEYS[t] ?? []) pending.add(k);
    if (c.type === "alert_correlation") pending.add("correlations");
    if (c.investigation_id) invs.add(c.investigation_id);
    // Regroupement : une rafale d'événements (appels d'outils d'un agent) ne déclenche qu'une relecture.
    if (!timer) timer = setTimeout(flush, 250);
  };
}

function parseFrame(frame: string): { event: string; data: string } | null {
  let event = "message";
  const data: string[] = [];
  for (const line of frame.split("\n")) {
    if (!line || line.startsWith(":")) continue;
    const i = line.indexOf(":");
    const field = i < 0 ? line : line.slice(0, i);
    const value = i < 0 ? "" : line.slice(i + 1).replace(/^ /, "");
    if (field === "event") event = value;
    else if (field === "data") data.push(value);
  }
  return data.length || event !== "message" ? { event, data: data.join("\n") } : null;
}

/** Ouvre et maintient le flux (à monter une seule fois, dans la mise en page authentifiée). */
export function useLiveStream() {
  const qc = useQueryClient();
  const { baseUrl, session } = useSettings();
  const mode = `${baseUrl}|${session?.user.analyst_id ?? ""}`;

  useEffect(() => {
    if (!session) return;
    const ctrl = new AbortController();
    const dispatch = makeFlusher(qc, mode);
    let after = 0;
    let everConnected = false;
    let missed = false;
    let backoff = 1000;

    const run = async () => {
      while (!ctrl.signal.aborted) {
        try {
          const res = await openStream(after, ctrl.signal);
          if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buf = "";
          for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
            let cut: number;
            while ((cut = buf.indexOf("\n\n")) >= 0) {
              const frame = parseFrame(buf.slice(0, cut));
              buf = buf.slice(cut + 2);
              if (!frame) continue;
              if (frame.event === "hello") {
                const first = !everConnected;
                everConnected = true;
                backoff = 1000;
                setStatus("live");
                const h = JSON.parse(frame.data) as { seq: number };
                if (after !== 0 && h.seq < after) missed = true; // service redémarré : numérotation repartie de zéro
                if (after === 0 || h.seq < after) after = h.seq;
                if (!first && missed) {
                  // Coupure : tout relire une fois, puis reprendre le temps réel.
                  void qc.invalidateQueries({ queryKey: [mode] });
                  reconnectSubscribers.forEach((f) => f());
                }
                missed = false;
              } else if (frame.event === "resync") {
                void qc.invalidateQueries({ queryKey: [mode] });
                reconnectSubscribers.forEach((f) => f());
                after = (JSON.parse(frame.data) as { seq: number }).seq;
              } else if (frame.event === "change") {
                const c = JSON.parse(frame.data) as LiveChange;
                after = c.seq;
                received += 1;
                lastAt = c.at;
                statusListeners.forEach((l) => l());
                dispatch(c);
                subscribers.forEach((f) => f(c));
              }
            }
          }
          // Fin normale (« bye » : le service renouvelle la connexion toutes les 4 minutes) : reconnexion immédiate.
        } catch {
          if (ctrl.signal.aborted) return;
          missed = true;
          setStatus("offline");
          await new Promise((r) => setTimeout(r, backoff));
          backoff = Math.min(backoff * 2, 15_000);
        }
      }
    };
    setStatus("connecting");
    void run();
    return () => {
      ctrl.abort();
      setStatus("connecting");
    };
  }, [qc, mode, session]);
}
