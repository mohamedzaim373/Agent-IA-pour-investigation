import { api } from "../../api/client";
import type { ServiceDay } from "../../api/types";
import { useEstablishment, useEstablishments, useServices } from "../../hooks/useForecast";
import { useMutate } from "../../hooks/useMutate";
import { formatTime } from "../../lib/format";
import { SEGMENT_LABEL } from "../../lib/labels";
import { useSelection } from "../../lib/store";

export function TopBar({
  day,
  service,
}: {
  day: ServiceDay | undefined;
  service: number | undefined;
}) {
  const { data: establishments } = useEstablishments();
  const establishment = useEstablishment();
  const { data: services } = useServices();
  const { setEstablishment, setService } = useSelection();

  const replay = useMutate(
    (dayId: number) =>
      api<{ running: boolean }>(`/api/service-days/${dayId}/replay`, { method: "POST" }),
    {
      success: (r) =>
        r.running ? "Service rejoué : 40 minutes en accéléré" : "Rejeu mis en pause",
    },
  );

  const minutes = day?.minutes_to_close ?? null;
  return (
    <header className="bar">
      {establishments && establishments.length > 1 ? (
        <select
          aria-label="Établissement"
          value={establishment?.id ?? ""}
          onChange={(e) => setEstablishment(Number(e.target.value))}
        >
          {establishments.map((e) => (
            <option key={e.id} value={e.id}>
              {e.name} · {SEGMENT_LABEL[e.segment]}
            </option>
          ))}
        </select>
      ) : (
        <b className="serif" style={{ fontSize: 19 }}>
          {establishment?.name}
        </b>
      )}
      {services && services.length > 0 && (
        <select
          aria-label="Service"
          value={service ?? ""}
          onChange={(e) => setService(Number(e.target.value))}
        >
          {services.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name} · {formatTime(s.open_time)}–{formatTime(s.close_time)}
            </option>
          ))}
        </select>
      )}
      <div className="clock">
        {minutes !== null && (
          <span className={`pill${minutes <= 30 ? " w" : ""}`}>
            {minutes > 0 ? `Fermeture dans ${minutes} min` : "Service fermé"}
          </span>
        )}
        <b aria-label="Heure du service">{day?.now ?? "--:--"}</b>
        {day?.demo_clock && (
          <button
            type="button"
            className="btn o s"
            disabled={replay.isPending}
            onClick={() => replay.mutate(day.id)}
          >
            {day.replay_running ? "Pause" : "Rejouer le service"}
          </button>
        )}
      </div>
    </header>
  );
}
