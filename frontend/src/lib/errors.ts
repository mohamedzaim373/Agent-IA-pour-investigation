/** Erreur renvoyée par l'API (statut HTTP et message lisible par l'analyste). */
export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}
