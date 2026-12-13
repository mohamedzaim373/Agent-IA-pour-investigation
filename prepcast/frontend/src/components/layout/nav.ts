import type { Role } from "../../api/types";

export interface NavItem {
  to: string;
  label: string;
  roles: Role[];
}

/** Pages are added here as they are built (phase 4 adds the rest of the access matrix). */
export const NAV: NavItem[] = [
  { to: "/", label: "Service en cours", roles: ["accueil", "cuisine", "direction"] },
];
