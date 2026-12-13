import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { describe, expect, it } from "vitest";

import type { Role } from "../api/types";
import { AuthContext } from "../auth/context";
import { RoleGuard } from "../auth/RoleGuard";

function renderAs(role: Role | null, path: string, roles: Role[]) {
  const user = role
    ? { id: 1, email: `${role}@x.ma`, role, establishment_id: 1, establishment_name: "Atlas" }
    : null;
  render(
    <AuthContext.Provider
      value={{ user, loading: false, login: async () => {}, logout: async () => {} }}
    >
      <MemoryRouter
        initialEntries={[path]}
        future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
      >
        <Routes>
          <Route path="/bilan" element={<RoleGuard roles={roles}>Bilan secret</RoleGuard>} />
          <Route path="/signaux" element={<p>Page signaux</p>} />
          <Route path="/connexion" element={<p>Page connexion</p>} />
        </Routes>
      </MemoryRouter>
    </AuthContext.Provider>,
  );
}

describe("RoleGuard", () => {
  it("opens the report to the direction", () => {
    renderAs("direction", "/bilan", ["direction"]);
    expect(screen.getByText("Bilan secret")).toBeInTheDocument();
  });

  it("sends the front desk back to its own page", () => {
    renderAs("accueil", "/bilan", ["direction"]);
    expect(screen.queryByText("Bilan secret")).not.toBeInTheDocument();
    expect(screen.getByText("Page signaux")).toBeInTheDocument();
  });

  it("asks a visitor to log in", () => {
    renderAs(null, "/bilan", ["direction"]);
    expect(screen.getByText("Page connexion")).toBeInTheDocument();
  });
});
