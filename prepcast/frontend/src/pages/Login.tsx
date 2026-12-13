import { useState } from "react";
import type { FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";

import { ApiError } from "../api/client";
import { useAuth } from "../auth/context";
import { Logo } from "../components/layout/Logo";

const DEMO_ACCOUNTS = ["accueil", "cuisine", "direction"].map(
  (role) => `${role}@atlas.prepcast.ma`,
);
const SHOW_DEMO = import.meta.env.DEV || import.meta.env.VITE_SHOW_DEMO_ACCOUNTS === "true";

export function Login() {
  const { user, login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  if (user) return <Navigate to="/" replace />;

  async function submit(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    setError(null);
    try {
      await login(email, password);
      const from = (location.state as { from?: string } | null)?.from ?? "/";
      navigate(from, { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Connexion impossible.");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-forest p-4">
      <form onSubmit={submit} className="w-full max-w-sm rounded-3xl bg-cream p-8 shadow-xl">
        <Logo size={40} />
        <p className="mt-2 text-sm text-ink/70">Prévoir juste assez, à chaque service.</p>

        <label className="label mt-8 block" htmlFor="email">
          E-mail
        </label>
        <input
          id="email"
          type="email"
          autoComplete="username"
          required
          className="input mt-1"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
        <label className="label mt-4 block" htmlFor="password">
          Mot de passe
        </label>
        <input
          id="password"
          type="password"
          autoComplete="current-password"
          required
          className="input mt-1"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        {error && (
          <p role="alert" className="mt-4 rounded-xl bg-alert/10 px-3 py-2 text-sm text-alert">
            {error}
          </p>
        )}
        <button type="submit" className="btn-primary mt-6 w-full" disabled={pending}>
          {pending ? "Connexion…" : "Se connecter"}
        </button>

        {SHOW_DEMO && (
          <div className="mt-6 border-t border-forest/10 pt-4 text-xs text-ink/60">
            <p className="font-semibold">Comptes de démonstration (Riad Hôtel Atlas)</p>
            <ul className="mt-1 space-y-0.5">
              {DEMO_ACCOUNTS.map((account) => (
                <li key={account}>
                  <button
                    type="button"
                    className="underline decoration-dotted hover:text-ember-dark"
                    onClick={() => setEmail(account)}
                  >
                    {account}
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
