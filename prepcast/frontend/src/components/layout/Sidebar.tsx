import { NavLink } from "react-router-dom";

import { useAuth } from "../../auth/context";
import { ROLE_LABEL } from "../../lib/labels";
import { NAV } from "../../lib/nav";
import { Logo } from "./Logo";

export function Sidebar({ toLaunch, onLogout }: { toLaunch: number; onLogout: () => void }) {
  const { user } = useAuth();
  if (!user) return null;
  const items = NAV.filter((item) => item.roles.includes(user.role));

  return (
    <aside>
      <Logo />
      <nav aria-label="Pages">
        {items.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            className={({ isActive }) => (isActive ? "active" : "")}
          >
            {item.label}
            {item.to === "/service" && toLaunch > 0 && <span className="ct">{toLaunch}</span>}
          </NavLink>
        ))}
      </nav>
      <div className="who">
        <span className="lbl">Connecté · {ROLE_LABEL[user.role]}</span>
        <b>{user.email}</b>
        <button type="button" onClick={onLogout}>
          Se déconnecter
        </button>
      </div>
      <p className="demo">Démonstrateur · établissements et données fictifs</p>
    </aside>
  );
}
