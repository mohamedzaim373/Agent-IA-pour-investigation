import { useEffect, useState } from "react";

import { useToast } from "../lib/store";

export function Toast() {
  const { message, error, seq } = useToast();
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    if (!message) return;
    setVisible(true);
    const timer = window.setTimeout(() => setVisible(false), 2600);
    return () => window.clearTimeout(timer);
  }, [message, seq]);

  return (
    <div className={`toast${visible ? " on" : ""}${error ? " err" : ""}`} role="status">
      {message}
    </div>
  );
}
