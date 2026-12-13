import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";

import type { Role } from "../api/types";
import { homeFor } from "../lib/nav";
import { useAuth } from "./context";

/** Renders its children only for a logged-in user whose role is allowed. */
export function RoleGuard({ roles, children }: { roles?: Role[]; children: ReactNode }) {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading)
    return (
      <p className="mut" style={{ padding: 32, textAlign: "center" }}>
        Chargement…
      </p>
    );
  if (!user) return <Navigate to="/connexion" replace state={{ from: location.pathname }} />;
  if (roles && !roles.includes(user.role)) return <Navigate to={homeFor(user.role)} replace />;
  return <>{children}</>;
}
