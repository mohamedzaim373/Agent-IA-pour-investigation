import { useQuery } from "@tanstack/react-query";

import { api, setEstablishmentId } from "../api/client";
import type { Establishment, Forecast, Service, ServiceDay, Signal } from "../api/types";
import { useAuth } from "../auth/context";
import { useSelection } from "../lib/store";

export const keys = {
  establishments: ["establishments"] as const,
  services: (est: number | null) => ["services", est] as const,
  today: (serviceId: number | null) => ["today", serviceId] as const,
  forecast: (dayId: number | null) => ["forecast", dayId] as const,
  signals: (dayId: number | null) => ["signals", dayId] as const,
};

export function useEstablishments() {
  return useQuery({
    queryKey: keys.establishments,
    queryFn: () => api<Establishment[]>("/api/establishments/mine"),
    staleTime: 5 * 60_000,
  });
}

/** The active establishment: the selected one if allowed, else the user's own. */
export function useEstablishment(): Establishment | undefined {
  const { user } = useAuth();
  const { establishmentId } = useSelection();
  const { data } = useEstablishments();
  const found =
    data?.find((e) => e.id === establishmentId) ??
    data?.find((e) => e.id === user?.establishment_id);
  // Every scoped request carries the active site (idempotent module setter).
  setEstablishmentId(found?.id ?? null);
  return found;
}

export function useServices() {
  const establishment = useEstablishment();
  return useQuery({
    queryKey: keys.services(establishment?.id ?? null),
    queryFn: () => api<Service[]>("/api/services"),
    enabled: !!establishment,
  });
}

export function useCurrentService(): Service | undefined {
  const { serviceId } = useSelection();
  const { data } = useServices();
  return data?.find((s) => s.id === serviceId) ?? data?.[0];
}

export function useServiceDay() {
  const service = useCurrentService();
  return useQuery({
    queryKey: keys.today(service?.id ?? null),
    queryFn: () => api<ServiceDay>(`/api/services/${service!.id}/today`),
    enabled: !!service,
    refetchInterval: 30_000, // the real clock moves even without events
  });
}

export function useForecast(dayId: number | undefined, enabled = true) {
  return useQuery({
    queryKey: keys.forecast(dayId ?? null),
    queryFn: () => api<Forecast>(`/api/forecast/${dayId}`),
    enabled: !!dayId && enabled,
    refetchInterval: 60_000,
    placeholderData: (previous) => previous,
  });
}

export function useSignals(dayId: number | undefined) {
  return useQuery({
    queryKey: keys.signals(dayId ?? null),
    queryFn: () => api<Signal[]>(`/api/service-days/${dayId}/signals`),
    enabled: !!dayId,
  });
}
