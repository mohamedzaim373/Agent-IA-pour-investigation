import { NavLink } from "react-router-dom";

import { useAuth } from "../../auth/context";
import { Logo } from "./Logo";
import { NAV } from "./nav";

export function Sidebar() {
  const { user } = useAuth();
  const items = NAV.filter((item) => user && item.roles.includes(user.role));

  return (
    <aside className="flex shrink-0 flex-col bg-forest text-cream md:min-h-screen md:w-60">
      <div className="px-5 py-5">
        <Logo light />
        <p className="mt-1 text-xs text-cream/60">Prévoir juste assez, à chaque service</p>
      </div>
      <nav className="flex gap-1 overflow-x-auto px-3 pb-3 md:flex-col md:pb-0">
        {items.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end
            className={({ isActive }) =>
              `whitespace-nowrap rounded-xl px-3 py-2 text-sm font-semibold transition ${
                isActive ? "bg-cream/10 text-saffron" : "text-cream/80 hover:bg-cream/5"
              }`
            }
          >
            {item.label}
          </NavLink>
        ))}
      </nav>
    </aside>
  );
}
