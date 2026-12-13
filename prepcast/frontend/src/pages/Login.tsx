import { useState } from "react";
import type { FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";

import { ApiError } from "../api/client";
import { useAuth } from "../auth/context";
import { Logo } from "../components/layout/Logo";
import { homeFor } from "../lib/nav";

const DEMO_ACCOUNTS: [string, string][] = [
  ["accueil@atlas.prepcast.ma", "Accueil · Riad Hôtel Atlas"],
  ["cuisine@atlas.prepcast.ma", "Cuisine · Riad Hôtel Atlas"],
  ["direction@atlas.prepcast.ma", "Direction · Riad Hôtel Atlas"],
  ["direction@zitoun.prepcast.ma", "Direction · Restaurant Dar Zitoun"],
  ["direction@majorelle.prepcast.ma", "Direction · Café Majorelle"],
  ["direction@groupe.prepcast.ma", "Direction multi-sites"],
];
const SHOW_DEMO = import.meta.env.DEV || import.meta.env.VITE_SHOW_DEMO_ACCOUNTS === "true";

export function Login() {
  const { user, login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  if (user) return <Navigate to={homeFor(user.role)} replace />;

  async function submit(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    setError(null);
    try {
      await login(email, password);
      const from = (location.state as { from?: string } | null)?.from;
      if (from && from !== "/") navigate(from, { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Connexion impossible.");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="login">
      <form onSubmit={submit}>
        <Logo dark size={36} />
        <p className="mut small" style={{ marginTop: 6 }}>
          Prévoir juste assez, à chaque service.
        </p>
        <label htmlFor="email">E-mail</label>
        <input
          id="email"
          type="email"
          autoComplete="username"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
        <label htmlFor="password">Mot de passe</label>
        <input
          id="password"
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        {error && (
          <p role="alert" className="err">
            {error}
          </p>
        )}
        <button
          type="submit"
          className="btn o"
          style={{ width: "100%", marginTop: 20 }}
          disabled={pending}
        >
          {pending ? "Connexion…" : "Se connecter"}
        </button>
        {SHOW_DEMO && (
          <div className="accounts">
            <b>Comptes de démonstration</b> (mot de passe dans .env.example)
            <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
              {DEMO_ACCOUNTS.map(([account, label]) => (
                <li key={account}>
                  <button type="button" onClick={() => setEmail(account)} title={account}>
                    {label}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}
      </form>
    </div>
  );
}
