import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import type { DishForecast } from "../api/types";
import { DishCard } from "../components/DishCard";

const crepes: DishForecast = {
  dish_id: 1,
  name: "Crêpes",
  prep_minutes: 8,
  unit_cost_mad: 3,
  stock: 6,
  model_available: true,
  low: 7,
  high: 9,
  level: 9,
  to_cook: 3,
  status: "go",
  launch_before: "09:42",
  model_version_id: 1,
  decision: null,
};

function renderCard(dish: Partial<DishForecast> = {}) {
  const onStock = vi.fn();
  const onDecide = vi.fn();
  render(
    <DishCard
      dish={{ ...crepes, ...dish }}
      index={0}
      canAct
      onStock={onStock}
      onDecide={onDecide}
    />,
  );
  return { onStock, onDecide };
}

describe("DishCard", () => {
  it("shows the quantity to cook, the range and the launch deadline", () => {
    renderCard();
    expect(screen.getByText("3")).toBeInTheDocument();
    expect(screen.getByText("À lancer avant 09:42")).toBeInTheDocument();
    expect(screen.getByText(/Fourchette 7 à 9 · niveau retenu 9/)).toBeInTheDocument();
  });

  it("says to launch now when late, and to wait when the stock is enough", () => {
    renderCard({ status: "late" });
    expect(screen.getByText("Lancer maintenant")).toBeInTheDocument();
    renderCard({ dish_id: 2, status: "wait", to_cook: 0 });
    expect(screen.getByText("Attendre")).toBeInTheDocument();
  });

  it("validates the advice, corrects it and changes the stock", () => {
    const { onStock, onDecide } = renderCard();
    fireEvent.click(screen.getByRole("button", { name: "Valider" }));
    expect(onDecide).toHaveBeenCalledWith(null);

    fireEvent.click(screen.getByRole("button", { name: "Corriger" }));
    fireEvent.change(screen.getByLabelText("Quantité du chef pour Crêpes"), {
      target: { value: "5" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    expect(onDecide).toHaveBeenLastCalledWith(5);

    fireEvent.click(screen.getByRole("button", { name: "Stock Crêpes : plus" }));
    expect(onStock).toHaveBeenCalledWith(7);
  });

  it("leaves the decision to the chef when the model is unavailable", () => {
    renderCard({
      model_available: false,
      low: null,
      high: null,
      level: null,
      to_cook: null,
      status: "unavailable",
    });
    expect(screen.getByText(/décidez sans le conseil/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Valider" })).toBeDisabled();
  });

  it("shows the chef's validated quantity", () => {
    renderCard({ decision: { chef_qty: 4, advised_qty: 3, decided_at: "09:31" } });
    expect(screen.getByText("Validé : 4 pièces")).toBeInTheDocument();
    expect(screen.getByText("4")).toBeInTheDocument();
  });
});
