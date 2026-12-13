import { Suspense, lazy } from "react";
import { Navigate, Route, Routes } from "react-router-dom";

import { useAuth } from "./auth/context";
import { RoleGuard } from "./auth/RoleGuard";
import { AppLayout } from "./components/layout/AppLayout";
import { NAV, homeFor } from "./lib/nav";
import { KitchenScreen } from "./pages/KitchenScreen";
import { Login } from "./pages/Login";
import { Menu } from "./pages/Menu";
import { Service } from "./pages/Service";
import { Settings } from "./pages/Settings";
import { Signals } from "./pages/Signals";

// The chart pages carry Recharts: loaded on demand.
const Model = lazy(() => import("./pages/Model").then((m) => ({ default: m.Model })));
const Report = lazy(() => import("./pages/Report").then((m) => ({ default: m.Report })));

const PAGES: Record<string, JSX.Element> = {
  "/service": <Service />,
  "/signaux": <Signals />,
  "/ecran": <KitchenScreen />,
  "/modele": <Model />,
  "/menu": <Menu />,
  "/bilan": <Report />,
  "/reglages": <Settings />,
};

function Home() {
  const { user } = useAuth();
  return <Navigate to={user ? homeFor(user.role) : "/connexion"} replace />;
}

export function App() {
  return (
    <Routes>
      <Route path="/connexion" element={<Login />} />
      <Route
        element={
          <RoleGuard>
            <AppLayout />
          </RoleGuard>
        }
      >
        <Route index element={<Home />} />
        {NAV.map((item) => (
          <Route
            key={item.to}
            path={item.to}
            element={
              <RoleGuard roles={item.roles}>
                <Suspense fallback={<p className="mut">Chargement…</p>}>{PAGES[item.to]}</Suspense>
              </RoleGuard>
            }
          />
        ))}
      </Route>
      <Route path="*" element={<Home />} />
    </Routes>
  );
}
