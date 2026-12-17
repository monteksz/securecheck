import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { useLogin } from "../lib/queries";
import { errorMessage } from "../lib/api";
import { Alert, Button, Field, Input } from "../components/ui";
import { Icon } from "../components/icons";

export default function LoginPage() {
  const { user, loading } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const login = useLogin();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  if (!loading && user) return <Navigate to="/" replace />;

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await login.mutateAsync({ email, password });
      const from = (location.state as { from?: string } | null)?.from;
      navigate(from && from !== "/login" ? from : "/", { replace: true });
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-bg px-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex items-center justify-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-accent text-accent-fg">
            <Icon name="shield" size={22} />
          </span>
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-fg">SecureCheck</h1>
            <p className="text-xs text-muted">Linux security auditing platform</p>
          </div>
        </div>
        <form onSubmit={onSubmit} className="space-y-4 rounded-xl border border-border bg-surface p-6 shadow-card" noValidate>
          <div>
            <h2 className="text-sm font-semibold text-fg">Sign in</h2>
            <p className="mt-0.5 text-xs text-muted">Use the account created by your administrator.</p>
          </div>
          {error && <Alert tone="danger" title="Sign-in failed">{error}</Alert>}
          <Field label="Email" htmlFor="email">
            <Input
              id="email"
              name="email"
              type="email"
              autoComplete="username"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@example.com"
            />
          </Field>
          <Field label="Password" htmlFor="password">
            <Input
              id="password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </Field>
          <Button type="submit" className="w-full" loading={login.isPending} icon="lock">
            Sign in
          </Button>
          <p className="text-[11px] leading-5 text-muted">
            Sessions use an HttpOnly cookie with CSRF protection. Failed attempts are rate limited and recorded in the
            audit log.
          </p>
        </form>
      </div>
    </div>
  );
}
