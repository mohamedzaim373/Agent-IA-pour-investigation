import type { AutonomyLevel, Policy } from "@/types/api";

export const LEVELS: AutonomyLevel[] = ["N0", "N1", "N2", "N3"];
export const levelRank = (l: AutonomyLevel) => LEVELS.indexOf(l);

/** Niveau maximal applicable : minimum du plafond de la politique SOC et de celui du rôle de l'analyste. */
export function maxLevelFor(policy: Policy | undefined, roleMax: AutonomyLevel | undefined): AutonomyLevel {
  const soc = policy?.max_autonomy_level ?? "N1";
  if (!roleMax) return soc;
  return levelRank(roleMax) < levelRank(soc) ? roleMax : soc;
}
