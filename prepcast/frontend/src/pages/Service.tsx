import { useQuery } from "@tanstack/react-query";

import { ApiError, api } from "../api/client";
import type { Dish, Service as ServiceT } from "../api/types";
import { formatMad, formatNumber, formatTime } from "../lib/format";

/** Phase 1: the establishment's services and menus. Phase 4 turns this into the live service board. */
export function Service() {
  const services = useQuery({
    queryKey: ["services"],
    queryFn: () => api<ServiceT[]>("/api/services"),
  });

  if (services.isPending) return <p className="text-ink/60">Chargement des services…</p>;
  if (services.isError) {
    const message = services.error instanceof ApiError ? services.error.message : "Erreur.";
    return <p className="rounded-xl bg-alert/10 p-4 text-alert">{message}</p>;
  }

  return (
    <div className="space-y-6">
      <h1 className="text-3xl text-forest">Services et menus</h1>
      <div className="grid gap-5 lg:grid-cols-2 xl:grid-cols-3">
        {services.data.map((service) => (
          <ServiceMenu key={service.id} service={service} />
        ))}
      </div>
    </div>
  );
}

function ServiceMenu({ service }: { service: ServiceT }) {
  const dishes = useQuery({
    queryKey: ["dishes", service.id],
    queryFn: () => api<Dish[]>(`/api/services/${service.id}/dishes`),
  });

  return (
    <section className="card">
      <p className="label">
        {formatTime(service.open_time)} – {formatTime(service.close_time)}
      </p>
      <h2 className="mt-1 text-xl text-forest">{service.name}</h2>
      <ul className="mt-4 divide-y divide-forest/10">
        {dishes.data?.map((dish) => (
          <li key={dish.id} className="flex items-baseline justify-between gap-3 py-2 text-sm">
            <span className="font-semibold">{dish.name}</span>
            <span className="text-ink/60">
              {formatNumber(dish.ratio_per_client)} / client · {formatMad(dish.unit_cost_mad, 1)} ·{" "}
              {dish.prep_minutes} min
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}
