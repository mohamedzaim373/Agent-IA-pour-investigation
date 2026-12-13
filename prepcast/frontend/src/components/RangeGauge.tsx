interface Props {
  low: number;
  high: number;
  level: number;
  stock: number;
}

/** Demand range (band), level kept (orange tick) and stock in place (dot). */
export function RangeGauge({ low, high, level, stock }: Props) {
  const max = Math.max(high, stock, level, 4) * 1.15;
  const pct = (x: number) => `${((x / max) * 100).toFixed(1)}%`;
  return (
    <div
      className="rng"
      title={`Fourchette ${low} à ${high}, niveau ${level}, stock ${stock}`}
      aria-hidden="true"
    >
      <div className="tr" />
      <div className="ba" style={{ left: pct(low), width: `calc(${pct(high)} - ${pct(low)})` }} />
      <div className="lv" style={{ left: pct(level) }} />
      <div className="sk" style={{ left: pct(stock) }} />
    </div>
  );
}
