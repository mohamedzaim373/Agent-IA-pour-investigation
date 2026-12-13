import { useState } from "react";

import type { DishForecast } from "../api/types";
import { formatTime } from "../lib/format";
import { MONOGRAM_COLORS, monogram } from "../lib/labels";
import { RangeGauge } from "./RangeGauge";
import { Stepper } from "./Stepper";

interface Props {
  dish: DishForecast;
  index: number;
  canAct: boolean;
  onStock: (quantity: number) => void;
  onDecide: (chefQty: number | null) => void;
}

function StatusChip({ dish }: { dish: DishForecast }) {
  if (dish.decision)
    return <span className="chip ok">Validé : {dish.decision.chef_qty} pièces</span>;
  switch (dish.status) {
    case "go":
      return <span className="chip go">À lancer avant {formatTime(dish.launch_before ?? "")}</span>;
    case "late":
      return <span className="chip late">Lancer maintenant</span>;
    case "wait":
      return <span className="chip wait">Attendre</span>;
    default:
      return <span className="chip wait">Conseil indisponible</span>;
  }
}

export function DishCard({ dish, index, canAct, onStock, onDecide }: Props) {
  const [correcting, setCorrecting] = useState(false);
  const [qty, setQty] = useState("");
  const available = dish.model_available && dish.to_cook !== null;
  const state = dish.decision
    ? "done"
    : dish.status === "go" || dish.status === "late"
      ? dish.status
      : "";

  const submit = () => {
    const value = Number.parseInt(qty, 10);
    if (Number.isNaN(value) || value < 0) return;
    onDecide(value);
    setCorrecting(false);
    setQty("");
  };

  return (
    <article className={`dish ${state}`} aria-label={dish.name}>
      <div className="dtop">
        <span
          className="mono"
          style={{ background: MONOGRAM_COLORS[index % MONOGRAM_COLORS.length] }}
        >
          {monogram(dish.name)}
        </span>
        <div>
          <div className="dname">{dish.name}</div>
          <div className="mut small">Préparation {dish.prep_minutes} min</div>
          <StatusChip dish={dish} />
        </div>
      </div>

      {available ? (
        <>
          <div className="cook">
            <b>{dish.decision ? dish.decision.chef_qty : dish.to_cook}</b>
            <span className="mut small">pièces à préparer</span>
          </div>
          <RangeGauge low={dish.low!} high={dish.high!} level={dish.level!} stock={dish.stock} />
          <div className="mut small">
            Fourchette {dish.low} à {dish.high} · niveau retenu {dish.level}
          </div>
        </>
      ) : (
        <div className="mut small">
          Le modèle ne répond pas pour ce plat : décidez sans le conseil.
        </div>
      )}

      <div className="drow">
        <span>Stock en place</span>
        <Stepper
          label={`Stock ${dish.name}`}
          value={dish.stock}
          onChange={onStock}
          disabled={!canAct}
        />
      </div>

      {canAct &&
        (correcting ? (
          <div className="drow">
            <input
              className="cs"
              style={{ width: 90 }}
              inputMode="numeric"
              aria-label={`Quantité du chef pour ${dish.name}`}
              value={qty}
              autoFocus
              onChange={(e) => setQty(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && submit()}
            />
            <button type="button" className="btn s" onClick={submit}>
              Enregistrer
            </button>
            <button type="button" className="btn l s" onClick={() => setCorrecting(false)}>
              Annuler
            </button>
          </div>
        ) : (
          <div className="drow">
            <button
              type="button"
              className="btn s"
              style={{ flex: 1 }}
              disabled={!available}
              onClick={() => onDecide(null)}
            >
              Valider
            </button>
            <button
              type="button"
              className="btn l s"
              style={{ flex: 1 }}
              onClick={() => setCorrecting(true)}
            >
              Corriger
            </button>
          </div>
        ))}
    </article>
  );
}
