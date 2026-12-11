import type { AutonomyLevel, Policy } from "@/types/api";

/** Rang d'un niveau (N0 < N1 < N2 …) : les niveaux eux-mêmes sont lus dans la politique du serveur. */
export const levelRank = (l: AutonomyLevel) => Number(String(l).replace(/\D/g, "")) || 0;

/** Niveau maximal applicable : minimum du plafond de la politique SOC et de celui du rôle de l'analyste. */
export function maxLevelFor(policy: Policy | undefined, roleMax: AutonomyLevel | undefined): AutonomyLevel {
  const soc = policy?.max_autonomy_level ?? "N1";
  if (!roleMax) return soc;
  return levelRank(roleMax) < levelRank(soc) ? roleMax : soc;
}
