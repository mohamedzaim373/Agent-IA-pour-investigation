import { create } from "zustand";
import { persist } from "zustand/middleware";

interface SelectionState {
  establishmentId: number | null;
  serviceId: number | null;
  setEstablishment: (id: number) => void;
  setService: (id: number | null) => void;
}

/** Selected site and service, kept across reloads. */
export const useSelection = create<SelectionState>()(
  persist(
    (set) => ({
      establishmentId: null,
      serviceId: null,
      setEstablishment: (id) => set({ establishmentId: id, serviceId: null }),
      setService: (id) => set({ serviceId: id }),
    }),
    { name: "prepcast.selection" },
  ),
);

interface ToastState {
  message: string | null;
  error: boolean;
  seq: number;
  show: (message: string, error?: boolean) => void;
}

export const useToast = create<ToastState>()((set) => ({
  message: null,
  error: false,
  seq: 0,
  show: (message, error = false) => set((s) => ({ message, error, seq: s.seq + 1 })),
}));

export const toast = (message: string, error = false): void =>
  useToast.getState().show(message, error);
