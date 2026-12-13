import { useQuery } from "@tanstack/react-query";
import { useOutletContext } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { api, apiBlob } from "../api/client";
import type { Report as ReportData } from "../api/types";
import { KpiCard } from "../components/KpiCard";
import type { PageContext } from "../components/layout/AppLayout";
import { formatMad, formatNumber } from "../lib/format";
import { toast } from "../lib/store";

export function Report() {
  const { establishment } = useOutletContext<PageContext>();
  const report = useQuery({
    queryKey: ["report", establishment.id],
    queryFn: () => api<ReportData>("/api/reports/summary"),
  });

  const exportCsv = async () => {
    try {
      const blob = await apiBlob("/api/reports/export.csv");
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `prepcast-bilan-${establishment.name.toLowerCase().replace(/\s+/g, "-")}.csv`;
      link.click();
      URL.revokeObjectURL(url);
      toast("Bilan exporté en CSV");
    } catch (e) {
      toast(e instanceof Error ? e.message : "Export impossible.", true);
    }
  };

  if (report.isError)
    return <div className="banner">Bilan indisponible : {report.error.message}</div>;
  const r = report.data;
  if (!r) return <p className="mut">Calcul du bilan…</p>;
  const k = r.kpis;
  const maxDish = Math.max(1, ...r.dishes.map((d) => Math.abs(d.avoided_mad)));

  return (
    <>
      <div className="head">
        <div>
          <div className="mut small">
            {r.establishment} · {r.days.length} derniers jours
          </div>
          <h1>{r.title}</h1>
        </div>
        <button type="button" className="btn l" onClick={() => void exportCsv()}>
          Exporter en CSV
        </button>
      </div>

      <div className="kpis">
        <KpiCard
          dark
          label="Gain net du mois"
          value={formatMad(k.net_gain_mad)}
          detail={`${formatMad(k.avoided_mad)} évités − ${formatMad(k.input_cost_mad)} de saisie − ${formatMad(k.subscription_mad)} d’abonnement`}
        />
        <KpiCard
          label="Restes pour 100 couverts"
          value={formatNumber(k.leftovers_per_100_with, 1)}
          detail={`sans conseil : ${formatNumber(k.leftovers_per_100_without, 1)}`}
        />
        <KpiCard
          label="Minutes de rupture"
          value={formatNumber(k.stockout_minutes_with, 1)}
          detail={`par service · sans conseil : ${formatNumber(k.stockout_minutes_without, 1)}`}
        />
        <KpiCard
          label="Écart conseil / chef"
          value={formatNumber(r.advice_gap.mean_gap_pieces, 1)}
          detail={`pièces en moyenne · ${r.advice_gap.corrections} correction${r.advice_gap.corrections > 1 ? "s" : ""} sur ${r.advice_gap.decisions} décision${r.advice_gap.decisions > 1 ? "s" : ""}`}
        />
      </div>

      <div className="grid2">
        <section className="card">
          <h2 style={{ fontSize: 20 }}>Restes par jour, pour 100 couverts</h2>
          <p className="mut small">
            <span style={{ color: "#EE7A3A", fontWeight: 700 }}>■</span> avec conseil ·{" "}
            <span style={{ color: "#A8BDB3", fontWeight: 700 }}>■</span> sans conseil
          </p>
          <div style={{ height: 240 }}>
            <ResponsiveContainer>
              <BarChart data={r.days} margin={{ top: 8, right: 8, bottom: 0, left: -18 }}>
                <CartesianGrid stroke="var(--line)" vertical={false} />
                <XAxis dataKey="day" tick={{ fontSize: 12 }} />
                <YAxis tick={{ fontSize: 12 }} />
                <Tooltip
                  formatter={(v) => [formatNumber(Number(v), 1), "Restes / 100 couverts"]}
                  labelFormatter={(d) => `Jour ${d}`}
                />
                <Bar dataKey="leftovers_per_100" isAnimationActive={false} radius={[4, 4, 0, 0]}>
                  {r.days.map((d) => (
                    <Cell key={d.day} fill={d.with_advice ? "#EE7A3A" : "#A8BDB3"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
        <section className="card">
          <h2 style={{ fontSize: 20 }}>Coût évité par plat</h2>
          {r.dishes.map((d) => (
            <div key={d.name} className="hbar">
              <span>{d.name}</span>
              <div
                className={d.avoided_mad < 0 ? "neg" : ""}
                style={{ width: `${(Math.abs(d.avoided_mad) / maxDish) * 100}%` }}
              />
              <b>{formatMad(d.avoided_mad)}</b>
            </div>
          ))}
        </section>
      </div>
    </>
  );
}
