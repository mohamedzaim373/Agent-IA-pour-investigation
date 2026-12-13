import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { useOutletContext } from "react-router-dom";

import { api } from "../api/client";
import type { CostSettings, Role, User } from "../api/types";
import { useAuth } from "../auth/context";
import type { PageContext } from "../components/layout/AppLayout";
import { useMutate } from "../hooks/useMutate";
import { formatMad, formatNumber, parseDecimal } from "../lib/format";
import { ROLE_LABEL } from "../lib/labels";
import { NAV } from "../lib/nav";

const ROLES: Role[] = ["accueil", "cuisine", "direction"];

function CostInput({
  label,
  value,
  onCommit,
}: {
  label: string;
  value: number;
  onCommit: (v: number) => void;
}) {
  const [draft, setDraft] = useState(formatNumber(value, 1));
  useEffect(() => setDraft(formatNumber(value, 1)), [value]);
  const commit = (v: number) => {
    if (Number.isNaN(v) || v <= 0 || v > 1000) return setDraft(formatNumber(value, 1));
    if (v !== value) onCommit(Math.round(v * 2) / 2);
  };
  return (
    <div className="step">
      <button
        type="button"
        aria-label={`${label} : moins`}
        disabled={value <= 0.5}
        onClick={() => commit(value - 0.5)}
      >
        −
      </button>
      <input
        aria-label={label}
        style={{ width: 64 }}
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={() => commit(parseDecimal(draft))}
        onKeyDown={(e) => e.key === "Enter" && commit(parseDecimal(draft))}
      />
      <button type="button" aria-label={`${label} : plus`} onClick={() => commit(value + 0.5)}>
        +
      </button>
    </div>
  );
}

export function Settings() {
  const { user } = useAuth();
  const { establishment, day } = useOutletContext<PageContext>();
  const queryClient = useQueryClient();
  const costs = useQuery({
    queryKey: ["settings", establishment.id],
    queryFn: () => api<CostSettings>("/api/establishments/me/settings"),
  });
  const users = useQuery({
    queryKey: ["users", establishment.id],
    queryFn: () => api<User[]>("/api/establishments/me/users"),
  });

  const saveCosts = useMutate(
    (body: { cost_stockout_mad: number; cost_waste_mad: number }) =>
      api<CostSettings>("/api/establishments/me/settings", {
        method: "PUT",
        body: JSON.stringify(body),
      }),
    {
      success: (s) =>
        `Coûts enregistrés : le niveau retenu passe au quantile ${formatNumber(s.critical_ratio, 2)}, réentraînement lancé`,
      invalidate: [["settings"], ["forecast"], ["ml-summary"], ["ml-report"]],
    },
  );
  const patchUser = useMutate(
    ({ id, patch }: { id: number; patch: Partial<Pick<User, "role" | "is_active">> }) =>
      api<User>(`/api/establishments/me/users/${id}`, {
        method: "PATCH",
        body: JSON.stringify(patch),
      }),
    { success: (u) => `${u.email} : mis à jour`, invalidate: [["users"]] },
  );
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("accueil");
  const [password, setPassword] = useState("");
  const createUser = useMutate(
    (body: { email: string; role: Role; password: string }) =>
      api<User>("/api/establishments/me/users", { method: "POST", body: JSON.stringify(body) }),
    { success: (u) => `Compte créé : ${u.email}`, invalidate: [["users"]] },
  );
  const reset = useMutate(() => api("/api/demo/reset", { method: "POST" }), {
    success: "Démo remise à zéro",
  });

  const c = costs.data;
  const setCost = (patch: Partial<CostSettings>) => {
    if (!c) return;
    saveCosts.mutate({
      cost_stockout_mad: c.cost_stockout_mad,
      cost_waste_mad: c.cost_waste_mad,
      ...patch,
    });
  };
  const submitUser = (e: FormEvent) => {
    e.preventDefault();
    createUser.mutate(
      { email: email.trim(), role, password },
      {
        onSuccess: () => {
          setEmail("");
          setPassword("");
        },
      },
    );
  };

  return (
    <>
      <div className="head">
        <div>
          <div className="mut small">{establishment.name}</div>
          <h1>Réglages</h1>
        </div>
        {day.demo_clock && (
          <button
            type="button"
            className="btn l"
            disabled={reset.isPending}
            onClick={() =>
              reset.mutate(undefined, { onSuccess: () => void queryClient.invalidateQueries() })
            }
          >
            Remettre la démo à zéro
          </button>
        )}
      </div>

      <div className="grid2" style={{ marginBottom: 16 }}>
        <section className="card">
          <h2 style={{ fontSize: 20 }}>Coût d’une erreur</h2>
          <p className="mut small">
            Le modèle prépare jusqu’au niveau où manquer coûte autant que jeter.
          </p>
          {c && (
            <>
              <div className="line">
                <span>
                  Rupture (Cr)
                  <br />
                  <span className="mut small">client sans son plat, par pièce</span>
                </span>
                <CostInput
                  label="Coût d’une rupture"
                  value={c.cost_stockout_mad}
                  onCommit={(v) => setCost({ cost_stockout_mad: v })}
                />
              </div>
              <div className="line">
                <span>
                  Reste (Cs)
                  <br />
                  <span className="mut small">pièce préparée et jetée</span>
                </span>
                <CostInput
                  label="Coût d’un reste"
                  value={c.cost_waste_mad}
                  onCommit={(v) => setCost({ cost_waste_mad: v })}
                />
              </div>
              <div className="line">
                <span>Ratio critique q* = Cr / (Cr + Cs)</span>
                <b className="serif" style={{ fontSize: 28 }}>
                  {formatNumber(c.critical_ratio, 3)}
                </b>
              </div>
              <p className="mut small">
                Avec {formatMad(c.cost_stockout_mad, 1)} et {formatMad(c.cost_waste_mad, 1)}, on
                prépare au quantile {formatNumber(c.critical_ratio * 100, 0)} % de la demande.
              </p>
            </>
          )}
        </section>

        <section className="card scroll">
          <h2 style={{ fontSize: 20 }}>Qui voit quoi</h2>
          <table className="t">
            <thead>
              <tr>
                <th>Page</th>
                {ROLES.map((r) => (
                  <th key={r}>{ROLE_LABEL[r]}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {NAV.map((item) => (
                <tr key={item.to}>
                  <td>{item.label}</td>
                  {ROLES.map((r) => (
                    <td key={r} aria-label={item.roles.includes(r) ? "oui" : "non"}>
                      {item.roles.includes(r)
                        ? r === "cuisine" && item.to === "/menu"
                          ? "Lecture"
                          : "✓"
                        : "–"}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mut small" style={{ marginTop: 10 }}>
            Aucune donnée de client : seulement des totaux. Le détail est agrégé puis supprimé après
            90 jours. Chaque validation, correction, import et réglage est inscrit au journal
            d’audit.
          </p>
        </section>
      </div>

      <section className="card scroll">
        <h2 style={{ fontSize: 20, marginBottom: 8 }}>Utilisateurs</h2>
        <table className="t">
          <thead>
            <tr>
              <th>E-mail</th>
              <th>Rôle</th>
              <th>Actif</th>
            </tr>
          </thead>
          <tbody>
            {(users.data ?? []).map((u) => (
              <tr key={u.id}>
                <td>{u.email}</td>
                <td>
                  <select
                    aria-label={`Rôle de ${u.email}`}
                    value={u.role}
                    disabled={u.id === user?.id}
                    onChange={(e) =>
                      patchUser.mutate({ id: u.id, patch: { role: e.target.value as Role } })
                    }
                  >
                    {ROLES.map((r) => (
                      <option key={r} value={r}>
                        {ROLE_LABEL[r]}
                      </option>
                    ))}
                  </select>
                </td>
                <td>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={u.is_active}
                    aria-label={`${u.email} actif`}
                    className={`sw${u.is_active ? " on" : ""}`}
                    disabled={u.id === user?.id}
                    onClick={() =>
                      patchUser.mutate({ id: u.id, patch: { is_active: !u.is_active } })
                    }
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <form className="form" onSubmit={submitUser}>
          <div style={{ flex: 1 }}>
            <label htmlFor="new-email">E-mail professionnel</label>
            <input
              id="new-email"
              type="email"
              required
              style={{ width: "100%" }}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="new-role">Rôle</label>
            <select id="new-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {ROLE_LABEL[r]}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="new-password">Mot de passe (10 caractères min.)</label>
            <input
              id="new-password"
              type="password"
              minLength={10}
              required
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
          <button type="submit" className="btn" disabled={createUser.isPending}>
            Créer le compte
          </button>
        </form>
      </section>
    </>
  );
}
