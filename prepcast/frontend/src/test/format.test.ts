import { describe, expect, it } from "vitest";

import {
  formatChange,
  formatMad,
  formatNumber,
  formatPercent,
  formatTime,
  parseDecimal,
} from "../lib/format";
import { monogram, signalText } from "../lib/labels";

const plain = (s: string) => s.replace(/[\u202f\u00a0]/g, " ");

describe("fr-FR formats", () => {
  it("writes dirhams, percents and decimals the French way", () => {
    expect(plain(formatMad(1665))).toBe("1 665 DH");
    expect(formatNumber(2.54, 1)).toBe("2,5");
    expect(plain(formatPercent(0.75))).toBe("75 %");
    expect(plain(formatChange(-16.4))).toBe("−16 %");
    expect(plain(formatChange(4))).toBe("+4 %");
  });

  it("parses a comma decimal and trims API times", () => {
    expect(parseDecimal("0,8")).toBe(0.8);
    expect(Number.isNaN(parseDecimal("abc"))).toBe(true);
    expect(formatTime("07:00:00")).toBe("07:00");
  });
});

describe("labels", () => {
  it("builds dish monograms", () => {
    expect(monogram("Crêpes")).toBe("C");
    expect(monogram("Jus d'orange pressé")).toBe("JO");
    expect(monogram("Œufs brouillés")).toBe("ŒB");
  });

  it("words a signal for each segment", () => {
    expect(signalText({ type: "departure", amount: 30 }, "hotel")).toBe("Départ de groupe : − 30");
    expect(signalText({ type: "departure", amount: 4 }, "restaurant")).toBe(
      "Réservation annulée : − 4",
    );
    expect(signalText({ type: "traffic_drop", amount: 20 }, "cafe")).toBe(
      "Baisse de passage : − 20 %",
    );
  });
});
