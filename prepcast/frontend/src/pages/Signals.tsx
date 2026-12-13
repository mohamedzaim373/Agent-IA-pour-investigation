import { useState } from "react";
import { useOutletContext } from "react-router-dom";

import { api } from "../api/client";
import type { ServiceDayUpdate, Signal, SignalType } from "../api/types";
import { useAuth } from "../auth/context";
import type { PageContext } from "../components/layout/AppLayout";
import { SignalFeed } from "../components/SignalFeed";
import { Stepper } from "../components/Stepper";
import { useSignals } from "../hooks/useForecast";
import { useMutate } from "../hooks/useMutate";
import { formatInt, formatPercent } from "../lib/format";
import { SEASONS, SEGMENT_TEXT, WEATHER, WEEKDAYS, signalText } from "../lib/labels";

function Seg({
  options,
  value,
  onChange,
  disabled,
  label,
}: {
  options: string[];
  value: number;
  onChange: (v: number) => void;
  disabled: boolean;
  label: string;
}) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map((o, i) => (
        <button
          key={o}
          type="button"
          className={i === value ? "on" : ""}
          aria-pressed={i === value}
          disabled={disabled}
          onClick={() => onChange(i)}
        >
          {o}
        </button>
      ))}
    </div>
  );
}

export function Signals() {
  const { user } = useAuth();
  const { establishment, day } = useOutletContext<PageContext>();
  const { data: signals } = useSignals(day.id);
  const canWrite = user?.role !== "cuisine";
  const text = SEGMENT_TEXT[establishment.segment];
  const [type, setType] = useState<SignalType>(text.quick[0]![0]);
  const [amount, setAmount] = useState("");
  const [note, setNote] = useState("");

  const patch = useMutate((update: ServiceDayUpdate) =>
    api(`/api/service-days/${day.id}`, { method: "PATCH", body: JSON.stringify(update) }),
  );
  const create = useMutate(
    (body: { type: SignalType; amount: number; note: string }) =>
      api<Signal>(`/api/service-days/${day.id}/signals`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    { success: (s) => `Signal envoyé en cuisine : ${signalText(s, establishment.segment)}` },
  );
  const cancel = useMutate(
    (s: Signal) => api<Signal>(`/api/signals/${s.id}`, { method: "DELETE" }),
    {
      success: "Signal annulé : la cuisine recalcule",
    },
  );
  const restore = useMutate(
    (s: Signal) => api<Signal>(`/api/signals/${s.id}/restore`, { method: "POST" }),
    {
      success: "Signal rétabli",
    },
  );

  const send = () => {
    const value = Number.parseInt(amount, 10);
    if (Number.isNaN(value) || value < 1) return;
    create.mutate(
      { type, amount: value, note: note.trim() },
      {
        onSuccess: () => {
          setAmount("");
          setNote("");
        },
      },
    );
  };

  const att = day.attendance;
  const groupMax = establishment.segment === "hotel" ? 0.6 : 0.3;

  return (
    <>
      <div className="head">
        <div>
          <div className="mut small">{establishment.name}</div>
          <h1>Signaux de l’accueil</h1>
        </div>
        <span className="pill">{formatInt(att.expected)} clients encore attendus</span>
      </div>
      {!canWrite && (
        <div className="banner">
          Lecture seule : l’accueil et la direction saisissent les signaux.
        </div>
      )}

      <div className="grid2">
        <section className="card">
          <h2 style={{ fontSize: 22 }}>Effectifs du service</h2>
          <div className="line">
            <span>Clients prévus</span>
            <Stepper
              label="Clients prévus"
              step={5}
              value={day.expected}
              disabled={!canWrite}
              onChange={(v) => patch.mutate({ expected: v })}
            />
          </div>
          <div className="line">
            <span>Déjà servis</span>
            <Stepper
              label="Déjà servis"
              step={5}
              value={day.served}
              disabled={!canWrite}
              onChange={(v) => patch.mutate({ served: v })}
            />
          </div>
          <div className="line">
            <span>Météo</span>
            <Seg
              label="Météo"
              options={WEATHER}
              value={day.weather}
              disabled={!canWrite}
              onChange={(v) => patch.mutate({ weather: v })}
            />
          </div>

          <h3 style={{ fontSize: 18, marginTop: 18 }}>Contexte du modèle</h3>
          <div className="line">
            <span>Jour</span>
            <select
              className="cs"
              aria-label="Jour"
              value={day.weekday}
              disabled={!canWrite}
              onChange={(e) => patch.mutate({ weekday: Number(e.target.value) })}
            >
              {WEEKDAYS.map((d, i) => (
                <option key={d} value={i}>
                  {d}
                </option>
              ))}
            </select>
          </div>
          <div className="line">
            <span>Saison</span>
            <Seg
              label="Saison"
              options={SEASONS}
              value={day.season}
              disabled={!canWrite}
              onChange={(v) => patch.mutate({ season: v })}
            />
          </div>
          <div className="line">
            <span>Ramadan</span>
            <button
              type="button"
              className={`sw${day.ramadan ? " on" : ""}`}
              role="switch"
              aria-checked={day.ramadan}
              aria-label="Ramadan"
              disabled={!canWrite}
              onClick={() => patch.mutate({ ramadan: !day.ramadan })}
            />
          </div>
          <div className="line">
            <span>Part de groupes</span>
            <span style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <input
                type="range"
                aria-label="Part de groupes"
                min={0}
                max={groupMax}
                step={0.05}
                disabled={!canWrite}
                defaultValue={day.group_share}
                key={day.group_share}
                onMouseUp={(e) => patch.mutate({ group_share: Number(e.currentTarget.value) })}
                onKeyUp={(e) => patch.mutate({ group_share: Number(e.currentTarget.value) })}
                onTouchEnd={(e) => patch.mutate({ group_share: Number(e.currentTarget.value) })}
              />
              <b style={{ width: 44 }}>{formatPercent(day.group_share)}</b>
            </span>
          </div>
        </section>

        <section className="card">
          <h2 style={{ fontSize: 22 }}>Envoyer un signal</h2>
          <p className="mut small">Des totaux seulement : jamais de nom ni de numéro de client.</p>
          <div className="quick">
            {text.quick.map(([t, label, hint]) => (
              <button
                key={t}
                type="button"
                className={type === t ? "on" : ""}
                aria-pressed={type === t}
                disabled={!canWrite}
                onClick={() => setType(t)}
              >
                {label}
                <small>{hint}</small>
              </button>
            ))}
          </div>
          <div className="form">
            <div>
              <label htmlFor="sig-amount">
                {type === "traffic_drop" ? "Baisse (%)" : "Nombre de clients"}
              </label>
              <input
                id="sig-amount"
                inputMode="numeric"
                style={{ width: 110 }}
                value={amount}
                disabled={!canWrite}
                onChange={(e) => setAmount(e.target.value)}
              />
            </div>
            <div style={{ flex: 1 }}>
              <label htmlFor="sig-note">Note (facultative, 120 caractères)</label>
              <input
                id="sig-note"
                maxLength={120}
                style={{ width: "100%" }}
                placeholder="ex. groupe de l’excursion"
                value={note}
                disabled={!canWrite}
                onChange={(e) => setNote(e.target.value)}
              />
            </div>
            <button
              type="button"
              className="btn o"
              disabled={!canWrite || create.isPending || !amount}
              onClick={send}
            >
              Envoyer en cuisine
            </button>
          </div>

          <h3 style={{ fontSize: 18, margin: "18px 0 8px" }}>Journal du service</h3>
          <SignalFeed
            signals={signals}
            segment={establishment.segment}
            onCancel={canWrite ? (s) => cancel.mutate(s) : undefined}
            onRestore={canWrite ? (s) => restore.mutate(s) : undefined}
          />
        </section>
      </div>
    </>
  );
}
