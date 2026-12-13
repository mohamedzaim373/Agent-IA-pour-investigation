import { useQuery } from "@tanstack/react-query";

import { api } from "../api/client";
import type { Dish } from "../api/types";
import { useAuth } from "../auth/context";
import { useCurrentService } from "../hooks/useForecast";
import { useMutate } from "../hooks/useMutate";
import { formatNumber, parseDecimal } from "../lib/format";

type Field = "name" | "ratio_per_client" | "unit_cost_mad" | "prep_minutes" | "start_stock";
const NUMERIC: Record<Exclude<Field, "name">, { label: string; decimals: number }> = {
  ratio_per_client: { label: "Part par client", decimals: 2 },
  unit_cost_mad: { label: "Coût (DH)", decimals: 1 },
  prep_minutes: { label: "Préparation (min)", decimals: 0 },
  start_stock: { label: "Stock de départ", decimals: 0 },
};

export function Menu() {
  const { user } = useAuth();
  const service = useCurrentService();
  const canEdit = user?.role === "direction";
  const dishes = useQuery({
    queryKey: ["dishes", service?.id],
    queryFn: () => api<Dish[]>(`/api/services/${service!.id}/dishes`),
    enabled: !!service,
  });
  const invalidate = [["dishes"], ["forecast"], ["ml-summary"]];

  const update = useMutate(
    ({ id, patch }: { id: number; patch: Partial<Dish> }) =>
      api<Dish>(`/api/dishes/${id}`, { method: "PATCH", body: JSON.stringify(patch) }),
    { success: (d) => `${d.name} : enregistré`, invalidate },
  );
  const remove = useMutate((d: Dish) => api(`/api/dishes/${d.id}`, { method: "DELETE" }), {
    success: (_r, d) => `${d.name} retiré du menu`,
    invalidate,
  });
  const add = useMutate(
    () => {
      const taken = new Set((dishes.data ?? []).map((d) => d.name));
      let name = "Nouveau plat";
      for (let i = 2; taken.has(name); i++) name = `Nouveau plat ${i}`;
      return api<Dish>(`/api/services/${service!.id}/dishes`, {
        method: "POST",
        body: JSON.stringify({
          name,
          ratio_per_client: 0.3,
          unit_cost_mad: 5,
          prep_minutes: 15,
          start_stock: 3,
        }),
      });
    },
    { success: (d) => `${d.name} ajouté : renommez-le dans le tableau`, invalidate },
  );

  const commit = (dish: Dish, field: Field, raw: string) => {
    if (field === "name") {
      const name = raw.trim();
      if (name && name !== dish.name) update.mutate({ id: dish.id, patch: { name } });
      return;
    }
    const value = NUMERIC[field].decimals ? parseDecimal(raw) : Number.parseInt(raw, 10);
    if (Number.isNaN(value) || value === dish[field]) return;
    update.mutate({ id: dish.id, patch: { [field]: value } });
  };

  return (
    <>
      <div className="head">
        <div>
          <div className="mut small">
            {service?.name} · un modèle est entraîné pour chaque plat actif
          </div>
          <h1>Menu du service</h1>
        </div>
        {canEdit && (
          <button
            type="button"
            className="btn o"
            disabled={add.isPending}
            onClick={() => add.mutate(undefined)}
          >
            Ajouter un plat
          </button>
        )}
      </div>
      {!canEdit && (
        <div className="banner">Lecture seule : seule la direction modifie le menu.</div>
      )}
      <section className="card scroll">
        <table className="t">
          <thead>
            <tr>
              <th>Actif</th>
              <th>Plat</th>
              {Object.values(NUMERIC).map((c) => (
                <th key={c.label}>{c.label}</th>
              ))}
              {canEdit && <th />}
            </tr>
          </thead>
          <tbody>
            {(dishes.data ?? []).map((d) => (
              <tr
                key={`${d.id}-${d.name}-${d.ratio_per_client}-${d.unit_cost_mad}-${d.prep_minutes}-${d.start_stock}`}
              >
                <td>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={d.active}
                    aria-label={`${d.name} actif`}
                    className={`sw${d.active ? " on" : ""}`}
                    disabled={!canEdit}
                    onClick={() => update.mutate({ id: d.id, patch: { active: !d.active } })}
                  />
                </td>
                <td>
                  <input
                    className="w"
                    aria-label="Nom du plat"
                    defaultValue={d.name}
                    disabled={!canEdit}
                    onBlur={(e) => commit(d, "name", e.target.value)}
                  />
                </td>
                {(Object.keys(NUMERIC) as (keyof typeof NUMERIC)[]).map((f) => (
                  <td key={f}>
                    <input
                      aria-label={`${NUMERIC[f].label} ${d.name}`}
                      inputMode="decimal"
                      defaultValue={formatNumber(d[f], NUMERIC[f].decimals)}
                      disabled={!canEdit}
                      onBlur={(e) => commit(d, f, e.target.value)}
                    />
                  </td>
                ))}
                {canEdit && (
                  <td>
                    <button type="button" className="btn l s" onClick={() => remove.mutate(d)}>
                      Retirer
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  );
}
