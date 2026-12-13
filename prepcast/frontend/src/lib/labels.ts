import type { Role, Segment, Signal, SignalType } from "../api/types";

export const ROLE_LABEL: Record<Role, string> = {
  accueil: "Accueil",
  cuisine: "Cuisine",
  direction: "Direction",
};

export const SEGMENT_LABEL: Record<Segment, string> = {
  hotel: "Hôtel",
  restaurant: "Restaurant",
  cafe: "Café",
};

export const WEATHER = ["Soleil", "Nuageux", "Pluie"];
export const WEEKDAYS = ["Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi", "Dimanche"];
export const SEASONS = ["Basse", "Moyenne", "Haute"];
export const MONOGRAM_COLORS = [
  "#123F36",
  "#B5491B",
  "#1E5A4B",
  "#C98A2B",
  "#5B6E3A",
  "#8A3B2B",
  "#2F6B73",
  "#7A5230",
];

interface SegmentText {
  departure: string;
  cancel: string;
  /** Quick buttons of the front desk: [type, label, hint] */
  quick: [SignalType, string, string][];
  departuresWord: string;
}

export const SEGMENT_TEXT: Record<Segment, SegmentText> = {
  hotel: {
    departure: "Départ de groupe",
    cancel: "Excursion annulée",
    departuresWord: "départs",
    quick: [
      ["departure", "Départ de groupe", "groupe qui part"],
      ["arrival", "Arrivée imprévue", "clients en plus"],
      ["traffic_drop", "Baisse générale", "en %"],
    ],
  },
  restaurant: {
    departure: "Réservation annulée",
    cancel: "Réservations maintenues",
    departuresWord: "annulés",
    quick: [
      ["departure", "Réservation annulée", "couverts annulés"],
      ["arrival", "Réservation ajoutée", "clients en plus"],
      ["traffic_drop", "Baisse générale", "en %"],
    ],
  },
  cafe: {
    departure: "Commande annulée",
    cancel: "Le soleil revient",
    departuresWord: "annulés",
    quick: [
      ["traffic_drop", "Baisse de passage", "en %"],
      ["arrival", "Hausse de passage", "clients en plus"],
      ["departure", "Commande annulée", "couverts"],
    ],
  },
};

export function signalText(signal: Pick<Signal, "type" | "amount">, segment: Segment): string {
  if (signal.type === "departure") return `${SEGMENT_TEXT[segment].departure} : − ${signal.amount}`;
  if (signal.type === "arrival")
    return `${segment === "hotel" ? "Arrivée imprévue" : "Hausse de passage"} : + ${signal.amount}`;
  return `Baisse de passage : − ${signal.amount} %`;
}

/** Two initials for the dish badge: "Jus d’orange pressé" → "JO". */
export function monogram(name: string): string {
  return name
    .split(/[\s'’]+/)
    .filter((w) => w.length > 2 || /^[A-ZÀ-ÝŒ]/.test(w))
    .slice(0, 2)
    .map((w) => w[0]!.toUpperCase())
    .join("");
}
