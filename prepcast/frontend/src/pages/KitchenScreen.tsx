import { useOutletContext } from "react-router-dom";

import type { PageContext } from "../components/layout/AppLayout";
import { formatInt, formatTime } from "../lib/format";

export function KitchenScreen() {
  const { day, forecast, forecastError, live } = useOutletContext<PageContext>();
  const dishes = forecast?.dishes ?? [];
  return (
    <div className="kitchen">
      <div className="head">
        <div>
          <div style={{ color: "#A9C7BB" }}>
            {formatInt(day.attendance.expected)} clients encore attendus ·{" "}
            {live ? "en direct" : "reconnexion…"}
          </div>
          <h1 style={{ color: "#fff" }}>Écran cuisine</h1>
        </div>
        <b className="serif" style={{ fontSize: 56, color: "var(--y)", fontWeight: 400 }}>
          {day.now}
        </b>
      </div>
      {forecastError && (
        <div className="banner" role="alert">
          Conseil indisponible : le chef décide sans le modèle.
        </div>
      )}
      <div className="kds">
        {dishes.map((d) => {
          const qty = d.decision ? d.decision.chef_qty : d.to_cook;
          const cls = d.decision ? "" : d.status === "go" || d.status === "late" ? d.status : "";
          let when = "Attendre";
          if (d.decision) when = "Validé par le chef";
          else if (d.status === "go") when = `À lancer avant ${formatTime(d.launch_before ?? "")}`;
          else if (d.status === "late") when = "Lancer maintenant";
          else if (d.status === "unavailable") when = "Conseil indisponible";
          return (
            <div key={d.dish_id} className={`kd ${cls}`}>
              <div className="n">{d.name}</div>
              <b>{qty ?? "–"}</b>
              <div className="when">{when}</div>
              <div className="when">
                Stock {d.stock} · préparation {d.prep_minutes} min
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
