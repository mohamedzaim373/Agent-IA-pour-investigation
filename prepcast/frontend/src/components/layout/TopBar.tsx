import { useEffect, useState } from "react";

import { useAuth } from "../../auth/context";
import { ROLE_LABEL, formatClock } from "../../lib/format";

export function TopBar() {
  const { user, logout } = useAuth();
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 15_000);
    return () => window.clearInterval(timer);
  }, []);

  if (!user) return null;
  return (
    <header className="flex flex-wrap items-center justify-between gap-3 border-b border-forest/10 bg-cream px-5 py-3">
      <div>
        <p className="label">Établissement</p>
        <p className="font-serif text-lg text-forest">{user.establishment_name}</p>
      </div>
      <div className="flex items-center gap-3">
        <span className="font-serif text-2xl tabular-nums text-forest" aria-label="Heure">
          {formatClock(now)}
        </span>
        <span className="rounded-full bg-forest/10 px-3 py-1 text-xs font-semibold text-forest">
          {ROLE_LABEL[user.role]}
        </span>
        <button type="button" className="btn-ghost py-1.5 text-sm" onClick={() => void logout()}>
          Se déconnecter
        </button>
      </div>
    </header>
  );
}
