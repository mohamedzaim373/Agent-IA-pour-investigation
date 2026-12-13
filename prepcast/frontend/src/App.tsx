import { Navigate, Route, Routes } from "react-router-dom";

import { RoleGuard } from "./auth/RoleGuard";
import { AppLayout } from "./components/layout/AppLayout";
import { Login } from "./pages/Login";
import { Service } from "./pages/Service";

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
        <Route index element={<Service />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
