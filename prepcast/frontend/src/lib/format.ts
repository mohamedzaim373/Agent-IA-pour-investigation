/** French (fr-FR) formats: narrow no-break spaces, comma decimals, "DH" for dirhams. */

const NNBSP = " ";

export function formatInt(value: number): string {
  return new Intl.NumberFormat("fr-FR", { maximumFractionDigits: 0 }).format(value);
}

export function formatNumber(value: number, fractionDigits = 0): string {
  return new Intl.NumberFormat("fr-FR", {
    minimumFractionDigits: fractionDigits,
    maximumFractionDigits: fractionDigits,
  }).format(value);
}

export function formatMad(value: number, fractionDigits = 0): string {
  return `${formatNumber(value, fractionDigits)}${NNBSP}DH`;
}

export function formatPercent(ratio: number, fractionDigits = 0): string {
  return new Intl.NumberFormat("fr-FR", {
    style: "percent",
    maximumFractionDigits: fractionDigits,
  }).format(ratio);
}

/** Signed percentage change, e.g. "−16 %", "+4 %". */
export function formatChange(percent: number): string {
  const rounded = Math.round(percent);
  const sign = rounded > 0 ? "+" : rounded < 0 ? "−" : "";
  return `${sign}${Math.abs(rounded)}${NNBSP}%`;
}

/** "07:00:00" (API) → "07:00" */
export function formatTime(value: string): string {
  return value.slice(0, 5);
}

/** "0,8" or "0.8" → 0.8 ; NaN when not a number */
export function parseDecimal(value: string): number {
  return Number.parseFloat(value.replace(",", ".").trim());
}
