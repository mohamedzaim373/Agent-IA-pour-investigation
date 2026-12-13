import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { getAccessToken } from "../api/client";
import { toast } from "../lib/store";

interface ServerMessage {
  type: "refresh";
  reason: string;
  toast: string | null;
}

/** Live channel of a service day: every event refetches the day, signals and forecast. */
export function useServiceSocket(dayId: number | undefined, establishmentId: number | undefined) {
  const queryClient = useQueryClient();
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    if (!dayId) return;
    let socket: WebSocket | null = null;
    let retry: number | undefined;
    let ping: number | undefined;
    let closed = false;

    const connect = () => {
      const token = getAccessToken();
      if (!token) {
        retry = window.setTimeout(connect, 2000);
        return;
      }
      const scheme = window.location.protocol === "https:" ? "wss" : "ws";
      const est = establishmentId ? `&est=${establishmentId}` : "";
      socket = new WebSocket(
        `${scheme}://${window.location.host}/ws/service/${dayId}?token=${token}${est}`,
      );
      socket.onopen = () => {
        setConnected(true);
        ping = window.setInterval(() => socket?.send("ping"), 25_000);
      };
      socket.onmessage = (event) => {
        const message = JSON.parse(String(event.data)) as ServerMessage;
        if (message.type !== "refresh") return;
        void queryClient.invalidateQueries({ queryKey: ["today"] });
        void queryClient.invalidateQueries({ queryKey: ["forecast", dayId] });
        void queryClient.invalidateQueries({ queryKey: ["signals", dayId] });
        if (message.toast) toast(message.toast);
      };
      socket.onclose = () => {
        setConnected(false);
        window.clearInterval(ping);
        if (!closed) retry = window.setTimeout(connect, 2000);
      };
    };
    connect();
    return () => {
      closed = true;
      window.clearTimeout(retry);
      window.clearInterval(ping);
      socket?.close();
    };
  }, [dayId, establishmentId, queryClient]);

  return connected;
}
