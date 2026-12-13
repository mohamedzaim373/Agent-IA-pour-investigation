import { useOutletContext } from "react-router-dom";

import { api } from "../api/client";
import type { Signal } from "../api/types";
import { useAuth } from "../auth/context";
import { DishCard } from "../components/DishCard";
import { KpiCard } from "../components/KpiCard";
import type { PageContext } from "../components/layout/AppLayout";
import { SignalFeed } from "../components/SignalFeed";
import { useSignals } from "../hooks/useForecast";
import { useMutate } from "../hooks/useMutate";
import { formatInt, formatMad } from "../lib/format";
import { SEGMENT_TEXT } from "../lib/labels";

export function Service() {
  const { user } = useAuth();
  const { establishment, day, forecast, forecastError } = useOutletContext<PageContext>();
  const { data: signals } = useSignals(day.id);
  const text = SEGMENT_TEXT[establishment.segment];
  const base = `/api/service-days/${day.id}`;

  const stock = useMutate(({ dishId, quantity }: { dishId: number; quantity: number }) =>
    api(`${base}/stocks/${dishId}`, { method: "PUT", body: JSON.stringify({ quantity }) }),
  );
  const decide = useMutate(
    ({ dishId, chefQty }: { dishId: number; chefQty: number | null; name: string }) =>
      api(`${base}/decisions`, {
        method: "POST",
        body: JSON.stringify({ dish_id: dishId, chef_qty: chefQty }),
      }),
    {
      success: (_r, a) =>
        a.chefQty === null
          ? `${a.name} : conseil validé`
          : `${a.name} : corrigé à ${a.chefQty} pièces`,
    },
  );
  const validateAll = useMutate(() => api(`${base}/decisions/all`, { method: "POST" }), {
    success: "Tout le menu est validé",
  });

  // « Simuler » : cancel the last active departure/drop, or restore what was cancelled.
  const active = (signals ?? []).filter((s) => !s.cancelled_at && s.type !== "arrival");
  const cancelled = (signals ?? []).filter((s) => s.cancelled_at);
  const simulate = useMutate(async (mode: "cancel" | "restore") => {
    if (mode === "cancel") {
      await api<Signal>(`/api/signals/${active[active.length - 1]!.id}`, { method: "DELETE" });
    } else {
      for (const s of cancelled)
        await api<Signal>(`/api/signals/${s.id}/restore`, { method: "POST" });
    }
    if (establishment.segment === "cafe") {
      await api(base, {
        method: "PATCH",
        body: JSON.stringify({ weather: mode === "cancel" ? 0 : 2 }),
      });
    }
  });

  const isManager = user?.role === "direction";
  const att = forecast?.attendance ?? day.attendance;
  const dishes = forecast?.dishes ?? [];
  const degraded = !!forecastError || dishes.some((d) => !d.model_available);

  return (
    <>
      <div className="head">
        <div>
          <div className="mut small">
            {establishment.name} · {establishment.city}
          </div>
          <h1>Service en cours</h1>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {isManager && (active.length > 0 || cancelled.length > 0) && (
            <button
              type="button"
              className="btn l"
              disabled={simulate.isPending}
              onClick={() => simulate.mutate(active.length > 0 ? "cancel" : "restore")}
            >
              {active.length > 0 ? `Simuler : ${text.cancel.toLowerCase()}` : "Rétablir le signal"}
            </button>
          )}
          <button
            type="button"
            className="btn o"
            disabled={validateAll.isPending || dishes.length === 0}
            onClick={() => validateAll.mutate(undefined)}
          >
            Valider tout le menu
          </button>
        </div>
      </div>

      {degraded && (
        <div className="banner" role="alert">
          {forecastError
            ? `Conseil indisponible (${forecastError.message}). Le chef garde la main : décidez sans le conseil.`
            : "Le modèle ne répond pas pour certains plats : ils restent à la décision du chef."}
        </div>
      )}

      <div className="kpis">
        <KpiCard
          dark
          label="Clients encore attendus"
          value={formatInt(att.expected)}
          detail={
            <div className="flow">
              <span>{formatInt(att.planned)} prévus</span>
              <span>− {formatInt(att.served)} servis</span>
              {att.departures > 0 && (
                <span>
                  − {att.departures} {text.departuresWord}
                </span>
              )}
              {att.arrivals > 0 && <span>+ {att.arrivals} arrivées</span>}
              {att.traffic_drop_pct > 0 && <span>− {att.traffic_drop_pct} % passage</span>}
            </div>
          }
        />
        <KpiCard
          label="Plats à relancer"
          value={forecast ? formatInt(forecast.kpis.dishes_to_launch) : "–"}
          detail={
            forecast?.kpis.late
              ? `dont ${forecast.kpis.late} en retard`
              : `sur ${dishes.length} plats`
          }
        />
        <KpiCard
          label="Pièces à préparer"
          value={forecast ? formatInt(forecast.kpis.total_pieces) : "–"}
          detail="pour tout le menu"
        />
        <KpiCard
          label="Restes évités estimés"
          value={forecast ? formatMad(forecast.kpis.avoided_waste_mad) : "–"}
          detail="sur ce service"
        />
      </div>

      <div className="split">
        <section className="board" aria-label="Plats du service">
          {dishes.map((dish, i) => (
            <DishCard
              key={dish.dish_id}
              dish={dish}
              index={i}
              canAct
              onStock={(quantity) => stock.mutate({ dishId: dish.dish_id, quantity })}
              onDecide={(chefQty) =>
                decide.mutate({ dishId: dish.dish_id, chefQty, name: dish.name })
              }
            />
          ))}
          {!forecast && !forecastError && <p className="mut">Calcul du conseil…</p>}
        </section>
        <section>
          <h2 style={{ fontSize: 22, marginBottom: 10 }}>Signaux de l’accueil</h2>
          <SignalFeed signals={signals} segment={establishment.segment} />
        </section>
      </div>
    </>
  );
}
