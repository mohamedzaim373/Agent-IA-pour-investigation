import { useQueryClient } from "@tanstack/react-query";
import { Outlet } from "react-router-dom";

import type { Establishment, Forecast, ServiceDay } from "../../api/types";
import { useAuth } from "../../auth/context";
import {
  useCurrentService,
  useEstablishment,
  useForecast,
  useServiceDay,
} from "../../hooks/useForecast";
import { useServiceSocket } from "../../hooks/useServiceSocket";
import { useSelection } from "../../lib/store";
import { Toast } from "../Toast";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";

/** What every page receives through the router outlet. */
export interface PageContext {
  establishment: Establishment;
  day: ServiceDay;
  forecast: Forecast | undefined;
  forecastError: Error | null;
  live: boolean;
}

export function AppLayout() {
  const { user, logout } = useAuth();
  const queryClient = useQueryClient();
  const establishment = useEstablishment();
  const service = useCurrentService();
  const dayQuery = useServiceDay();
  const day = dayQuery.data;
  const canForecast = user?.role !== "accueil";
  const forecastQuery = useForecast(day?.id, canForecast);
  const live = useServiceSocket(day?.id, establishment?.id);

  const signOut = () => {
    void logout().finally(() => {
      queryClient.clear();
      useSelection.setState({ serviceId: null });
    });
  };

  let body;
  if (dayQuery.isError) {
    body = <div className="banner">Service indisponible : {dayQuery.error.message}</div>;
  } else if (!establishment || !day) {
    body = <p className="mut">Chargement du service…</p>;
  } else {
    const context: PageContext = {
      establishment,
      day,
      forecast: forecastQuery.data,
      forecastError: forecastQuery.error,
      live,
    };
    body = <Outlet context={context} />;
  }

  return (
    <div className="app">
      <Sidebar toLaunch={forecastQuery.data?.kpis.dishes_to_launch ?? 0} onLogout={signOut} />
      <div>
        <TopBar day={day} service={service?.id} />
        <main>{body}</main>
      </div>
      <Toast />
    </div>
  );
}
