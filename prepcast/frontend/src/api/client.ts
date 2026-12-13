import type { TokenResponse } from "./types";

/** Error carrying a French message for the UI. status 0 means the server could not be reached. */
export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

let accessToken: string | null = null;
let establishmentId: number | null = null;
let onSessionLost: () => void = () => undefined;
let refreshing: Promise<TokenResponse | null> | null = null;

export function setAccessToken(token: string | null): void {
  accessToken = token;
}

export function getAccessToken(): string | null {
  return accessToken;
}

/** Active establishment, sent as X-Establishment-Id (multi-site direction accounts). */
export function setEstablishmentId(id: number | null): void {
  establishmentId = id;
}

export function setSessionLostHandler(handler: () => void): void {
  onSessionLost = handler;
}

async function parseError(response: Response): Promise<ApiError> {
  let message = "Une erreur est survenue. Réessayez.";
  try {
    const body = (await response.json()) as { detail?: unknown };
    if (typeof body.detail === "string") message = body.detail;
  } catch {
    /* empty or non-JSON body */
  }
  if (response.status >= 500) message = "Le serveur a rencontré une erreur. Réessayez.";
  return new ApiError(message, response.status);
}

async function send(path: string, init: RequestInit): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.body && !(init.body instanceof FormData))
    headers.set("Content-Type", "application/json");
  if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);
  if (establishmentId !== null) headers.set("X-Establishment-Id", String(establishmentId));
  try {
    return await fetch(path, { ...init, headers, credentials: "same-origin" });
  } catch {
    throw new ApiError("Serveur injoignable. Le chef garde la main : décidez sans le conseil.", 0);
  }
}

/** Ask for a new access token with the httpOnly refresh cookie. Concurrent calls share one request. */
export function refreshSession(): Promise<TokenResponse | null> {
  refreshing ??= (async () => {
    try {
      const response = await send("/api/auth/refresh", { method: "POST" });
      if (!response.ok) return null;
      const body = (await response.json()) as TokenResponse;
      setAccessToken(body.access_token);
      return body;
    } catch {
      return null;
    } finally {
      refreshing = null;
    }
  })();
  return refreshing;
}

async function request(path: string, init: RequestInit): Promise<Response> {
  let response = await send(path, init);
  if (response.status === 401 && !path.startsWith("/api/auth/")) {
    if (await refreshSession()) {
      response = await send(path, init);
    } else {
      setAccessToken(null);
      onSessionLost();
    }
  }
  if (!response.ok) throw await parseError(response);
  return response;
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await request(path, init);
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export async function apiBlob(path: string): Promise<Blob> {
  return (await request(path, {})).blob();
}

export const json = (body: unknown): RequestInit => ({ body: JSON.stringify(body) });
