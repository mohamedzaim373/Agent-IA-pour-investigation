/** French (fr-FR) formats: narrow no-break spaces, comma decimals, "DH" for dirhams. */

const NNBSP = " ";
const integer = new Intl.NumberFormat("fr-FR", { maximumFractionDigits: 0 });
const decimal = new Intl.NumberFormat("fr-FR", { maximumFractionDigits: 2 });

export function formatInt(value: number): string {
  return integer.format(value);
}

export function formatNumber(value: number): string {
  return decimal.format(value);
}

export function formatMad(value: number, fractionDigits = 0): string {
  const formatted = new Intl.NumberFormat("fr-FR", {
    minimumFractionDigits: fractionDigits,
    maximumFractionDigits: fractionDigits,
  }).format(value);
  return `${formatted}${NNBSP}DH`;
}

export function formatPercent(ratio: number, fractionDigits = 0): string {
  return new Intl.NumberFormat("fr-FR", {
    style: "percent",
    maximumFractionDigits: fractionDigits,
  }).format(ratio);
}

/** "07:00:00" (API) → "07:00" */
export function formatTime(value: string): string {
  return value.slice(0, 5);
}

export function formatClock(date: Date, timeZone = "Africa/Casablanca"): string {
  return new Intl.DateTimeFormat("fr-FR", { hour: "2-digit", minute: "2-digit", timeZone }).format(
    date,
  );
}

export const ROLE_LABEL = {
  accueil: "Accueil",
  cuisine: "Cuisine",
  direction: "Direction",
} as const;
