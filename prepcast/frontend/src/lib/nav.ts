import type { Role } from "../api/types";

export interface NavItem {
  to: string;
  label: string;
  roles: Role[];
}

/** Pages of the platform and who opens them (same matrix as the Réglages page). */
export const NAV: NavItem[] = [
  { to: "/service", label: "Service en cours", roles: ["direction", "cuisine"] },
  { to: "/signaux", label: "Signaux de l’accueil", roles: ["direction", "cuisine", "accueil"] },
  { to: "/ecran", label: "Écran cuisine", roles: ["direction", "cuisine"] },
  { to: "/modele", label: "Modèle IA", roles: ["direction", "cuisine"] },
  { to: "/menu", label: "Menu", roles: ["direction", "cuisine"] },
  { to: "/bilan", label: "Bilan", roles: ["direction"] },
  { to: "/reglages", label: "Réglages", roles: ["direction"] },
];

export function homeFor(role: Role): string {
  return role === "accueil" ? "/signaux" : "/service";
}
