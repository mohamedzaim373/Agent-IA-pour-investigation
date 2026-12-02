import { ApiError } from "./errors";
import { backend } from "./backend";

/** Point d'accès unique aux données de l'interface : l'API du service (src/lib/backend.ts). */
export const api = backend;

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return "Erreur inattendue.";
}
