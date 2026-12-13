import { useQuery } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useOutletContext } from "react-router-dom";
import {
  Area,
  CartesianGrid,
  ComposedChart,
  Line,
  ResponsiveContainer,
  Scatter,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { api } from "../api/client";
import type { DishSummary, ImportResult, ModelReport } from "../api/types";
import { useAuth } from "../auth/context";
import { KpiCard } from "../components/KpiCard";
import type { PageContext } from "../components/layout/AppLayout";
import { useCurrentService } from "../hooks/useForecast";
import { useMutate } from "../hooks/useMutate";
import { formatChange, formatMad, formatNumber, formatPercent } from "../lib/format";
import { toast } from "../lib/store";

export function Model() {
  const { user } = useAuth();
  const { forecast } = useOutletContext<PageContext>();
  const service = useCurrentService();
  const isManager = user?.role === "direction";
  const fileInput = useRef<HTMLInputElement>(null);
  const [picked, setPicked] = useState<number | null>(null);
  const [importResult, setImportResult] = useState<ImportResult | null>(null);

  const summary = useQuery({
    queryKey: ["ml-summary", service?.id],
    queryFn: () => api<DishSummary[]>(`/api/ml/services/${service!.id}/summary`),
    enabled: !!service,
  });
  const dishes = summary.data ?? [];
  const dishId = dishes.some((d) => d.dish_id === picked) ? picked : (dishes[0]?.dish_id ?? null);
  const report = useQuery({
    queryKey: ["ml-report", dishId],
    queryFn: () => api<ModelReport>(`/api/ml/dishes/${dishId}/report`),
    enabled: dishId !== null,
  });

  const invalidate = [["ml-summary"], ["ml-report"], ["forecast"]];
  const train = useMutate(
    () =>
      api<{ trained: number; seconds: number }>("/api/ml/train", {
        method: "POST",
        body: JSON.stringify({ service_id: service?.id }),
      }),
    {
      success: (r) => `${r.trained} plats réentraînés en ${formatNumber(r.seconds, 1)} s`,
      invalidate,
    },
  );
  const upload = useMutate(
    (file: File) => {
      const form = new FormData();
      form.append("file", file);
      return api<ImportResult>("/api/ml/import-csv", { method: "POST", body: form });
    },
    {
      success: (r) =>
        `${r.valid} lignes valides sur ${r.lines} · ${r.retrained.length} plat(s) réentraîné(s)`,
      invalidate,
    },
  );

  const r = report.data;
  const points = (r?.points ?? []).map((p) => ({
    ...p,
    band: [p.low, p.high] as [number, number],
  }));

  return (
    <>
      <div className="head">
        <div>
          <div className="mut small">
            Un modèle par plat · historique simulé (preuve de concept)
          </div>
          <h1>Modèle IA</h1>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <select
            className="cs"
            aria-label="Plat"
            value={dishId ?? ""}
            onChange={(e) => setPicked(Number(e.target.value))}
          >
            {dishes.map((d) => (
              <option key={d.dish_id} value={d.dish_id}>
                {d.name}
              </option>
            ))}
          </select>
          {isManager && (
            <>
              <button
                type="button"
                className="btn"
                disabled={train.isPending}
                onClick={() => train.mutate(undefined)}
              >
                {train.isPending ? "Entraînement…" : "Réentraîner"}
              </button>
              <button
                type="button"
                className="btn l"
                disabled={upload.isPending}
                onClick={() => fileInput.current?.click()}
              >
                Importer un CSV
              </button>
              <input
                ref={fileInput}
                type="file"
                accept=".csv,text/csv"
                hidden
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = "";
                  if (!file) return;
                  if (file.size > 5 * 1024 * 1024)
                    return toast("Fichier trop lourd (5 Mo au plus).", true);
                  upload.mutate(file, { onSuccess: setImportResult });
                }}
              />
            </>
          )}
        </div>
      </div>

      {importResult && importResult.errors.length > 0 && (
        <div className="banner">
          {importResult.errors.length} ligne(s) refusée(s) :{" "}
          {importResult.errors
            .slice(0, 5)
            .map((e) => `ligne ${e.line} : ${e.message}`)
            .join(" · ")}
          {importResult.too_few_rows.length > 0 &&
            ` · moins de 30 lignes : ${importResult.too_few_rows.join(", ")}`}
        </div>
      )}
      {(summary.isError || report.isError) && (
        <div className="banner">
          Modèle indisponible : {(summary.error ?? report.error)?.message}
        </div>
      )}

      {r && (
        <>
          <div className="kpis">
            <KpiCard
              dark
              label="Coût des écarts vs méthode du chef"
              value={formatChange(r.cost_gap_pct)}
              detail={`${formatMad(r.cost_model)} contre ${formatMad(r.cost_chef)} sur ${r.n_test} jours de test`}
            />
            <KpiCard
              label="Erreur moyenne (MAE)"
              value={formatNumber(r.mae_model, 1)}
              detail={`pièces · chef ${formatNumber(r.mae_baseline, 1)}`}
            />
            <KpiCard
              label="Couverture 10–90 %"
              value={formatPercent(r.coverage)}
              detail="des jours réels dans la fourchette"
            />
            <KpiCard
              label="Restes / ruptures"
              value={`${r.waste_model} / ${r.short_model}`}
              detail={`pièces · chef ${r.waste_chef} / ${r.short_chef}`}
            />
          </div>

          <div className="grid2" style={{ marginBottom: 16 }}>
            <section className="card">
              <h2 style={{ fontSize: 20 }}>Validation sur les derniers jours</h2>
              <p className="mut small">
                Bande 10–90 %, médiane prévue et pièces réellement consommées.
              </p>
              <div style={{ height: 260 }}>
                <ResponsiveContainer>
                  <ComposedChart
                    data={points}
                    margin={{ top: 10, right: 10, bottom: 0, left: -18 }}
                  >
                    <CartesianGrid stroke="var(--line)" vertical={false} />
                    <XAxis dataKey="day" tick={{ fontSize: 12 }} />
                    <YAxis tick={{ fontSize: 12 }} allowDecimals={false} />
                    <Tooltip
                      formatter={(value, name) =>
                        Array.isArray(value)
                          ? [`${value[0]} à ${value[1]}`, "Fourchette"]
                          : [value, name]
                      }
                      labelFormatter={(d) => `Jour ${d}`}
                    />
                    <Area
                      dataKey="band"
                      name="Fourchette"
                      fill="#9FC4B4"
                      fillOpacity={0.55}
                      stroke="none"
                      isAnimationActive={false}
                    />
                    <Line
                      dataKey="median"
                      name="Médiane"
                      stroke="#123F36"
                      strokeWidth={2}
                      dot={false}
                      isAnimationActive={false}
                    />
                    <Scatter
                      dataKey="actual"
                      name="Réel"
                      fill="#EE7A3A"
                      isAnimationActive={false}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </section>
            <section className="card">
              <h2 style={{ fontSize: 20 }}>Ce qui pèse dans la prévision</h2>
              <p className="mut small">Importance par permutation, sur le niveau retenu.</p>
              {r.importances.map((i) => (
                <div key={i.feature} className="imp">
                  <span>{i.label}</span>
                  <div style={{ width: `${Math.max(2, i.share * 100)}%` }} />
                  <b>{formatPercent(i.share)}</b>
                </div>
              ))}
              <p className="mut small" style={{ marginTop: 10 }}>
                {r.n_rows} jours d’historique ({r.source === "imported" ? "importé" : "simulé"}) ·
                entraîné en {formatNumber(r.seconds, 2)} s · quantile retenu{" "}
                {formatNumber(r.q_star, 3)}
              </p>
            </section>
          </div>
        </>
      )}

      <section className="card scroll" style={{ marginBottom: 16 }}>
        <h2 style={{ fontSize: 20, marginBottom: 8 }}>Tous les plats du service</h2>
        <table className="t">
          <thead>
            <tr>
              <th>Plat</th>
              <th>Historique</th>
              <th>MAE (pièces)</th>
              <th>Couverture</th>
              <th>Coût vs chef</th>
              <th>Conseil actuel</th>
            </tr>
          </thead>
          <tbody>
            {dishes.map((d) => {
              const f = forecast?.dishes.find((x) => x.dish_id === d.dish_id);
              return (
                <tr key={d.dish_id}>
                  <td>
                    <button type="button" className="btn l s" onClick={() => setPicked(d.dish_id)}>
                      {d.name}
                    </button>
                  </td>
                  <td>
                    <span className="pill2">{d.source === "imported" ? "Importé" : "Simulé"}</span>
                  </td>
                  <td>{formatNumber(d.mae_model, 1)}</td>
                  <td>{formatPercent(d.coverage)}</td>
                  <td>{formatChange(d.cost_gap_pct)}</td>
                  <td>{f?.low != null ? `${f.low} à ${f.high} · niveau ${f.level}` : "–"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>

      <section className="card">
        <h2 style={{ fontSize: 20 }}>Comment le modèle fonctionne</h2>
        <p>
          Pour chaque plat, trois modèles de gradient boosting (scikit-learn, 200 itérations,
          profondeur 3) prévoient les pièces consommées par client restant : le bas de la fourchette
          (10 %), le haut (90 %) et le niveau retenu, au quantile Cr / (Cr + Cs). Les variables :
          clients attendus, week-end, météo, saison, Ramadan et part de groupes.
        </p>
        <p className="mut small">
          Multipliés par les clients encore attendus, ils donnent la fourchette et la quantité à
          préparer, moins le stock en place. Le test compare le modèle à la méthode du chef sur les
          20 % de jours les plus récents. L’historique est simulé : à remplacer par l’import CSV des
          vraies consommations.
        </p>
      </section>
    </>
  );
}
