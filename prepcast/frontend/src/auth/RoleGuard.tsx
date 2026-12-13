import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";

import type { Role } from "../api/types";
import { useAuth } from "./context";

/** Renders its children only for a logged-in user whose role is allowed. */
export function RoleGuard({ roles, children }: { roles?: Role[]; children: ReactNode }) {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return <p className="p-8 text-center text-ink/60">Chargement…</p>;
  }
  if (!user) {
    return <Navigate to="/connexion" replace state={{ from: location.pathname }} />;
  }
  if (roles && !roles.includes(user.role)) {
    return (
      <div className="p-8">
        <h1 className="font-serif text-2xl text-forest">Accès refusé</h1>
        <p className="mt-2 text-ink/70">Cette page n’est pas ouverte à votre rôle.</p>
      </div>
    );
  }
  return <>{children}</>;
}
