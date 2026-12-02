import { useSyncExternalStore } from "react";
import type { User } from "@/types/api";

export interface Session { token: string; user: User; provider?: "token" | "keycloak" }
const KEYS = { base: "soc.apiBase", session: "soc.session", theme: "soc.theme" } as const;
// Application unifiée : l'API est servie par le même processus, sous /api (même origine, pas de CORS).
const DEFAULT_BASE = (import.meta.env["VITE_API_BASE_URL"] as string | undefined) ?? "/api";

const listeners = new Set<() => void>();
function read(key: string): string | null {
  try {
    return typeof window === "undefined" ? null : window.localStorage.getItem(key);
  } catch {
    return null;
  }
}
function write(key: string, value: string | null) {
  try {
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch {
    /* stockage indisponible (navigation privée) : réglage non conservé */
  }
  listeners.forEach((l) => l());
}

export const getBaseUrl = () => (read(KEYS.base) || DEFAULT_BASE).replace(/\/$/, "");
export const setBaseUrl = (url: string) => write(KEYS.base, url.trim() || null);
export const getTheme = (): "dark" | "light" => (read(KEYS.theme) === "light" ? "light" : "dark");
export const setTheme = (t: "dark" | "light") => write(KEYS.theme, t);
/** Session Keycloak : gardée en mémoire seulement (le jeton n'est jamais écrit dans le navigateur). */
let memorySession: Session | null = null;

export function getSession(): Session | null {
  if (memorySession) return memorySession;
  const raw = read(KEYS.session);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as Session;
  } catch {
    return null;
  }
}
export function setSession(s: Session | null, persist = true) {
  memorySession = persist ? null : s;
  write(KEYS.session, persist && s ? JSON.stringify(s) : null);
}

export interface SettingsSnapshot { baseUrl: string; session: Session | null; theme: "dark" | "light" }
let cacheKey = "";
let cache: SettingsSnapshot = { baseUrl: DEFAULT_BASE, session: null, theme: "dark" };
function snapshot(): SettingsSnapshot {
  const key = [read(KEYS.base), memorySession ? `mem:${memorySession.user.analyst_id ?? ""}` : read(KEYS.session), read(KEYS.theme)].join("§");
  if (key !== cacheKey) {
    cacheKey = key;
    cache = { baseUrl: getBaseUrl(), session: getSession(), theme: getTheme() };
  }
  return cache;
}
function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}
export function useSettings(): SettingsSnapshot {
  return useSyncExternalStore(subscribe, snapshot, snapshot);
}
/** Droits renvoyés par GET /api/me (config/analysts.yaml). */
export const canApprove = (s: Session | null) => !!s?.user.can_approve;
export const canAct = (s: Session | null) => !!s && (s.user.tools?.length ?? 0) > 0;
export const canReadAudit = (s: Session | null) => !!s?.user.can_read_audit;
