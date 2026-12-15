import { FormEvent, useState } from "react";
import type { AuthSession } from "./authTypes";

interface RegisterPageProps {
  onAuthenticated?: (session: AuthSession) => void;
  onSwitchToLogin?: () => void;
}

export function RegisterPage({ onAuthenticated, onSwitchToLogin }: RegisterPageProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [organizationName, setOrganizationName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch("/api/v1/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email,
          password,
          full_name: fullName,
          organization_name: organizationName || undefined,
          device_name: "SentinelX Web Console",
        }),
      });
      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) {
        setError(typeof data.detail === "string" ? data.detail : "Registration failed");
        return;
      }
      onAuthenticated?.({
        accessToken: String(data.access_token),
        refreshToken: String(data.refresh_token),
        role: String(data.role),
        user: data.user as AuthSession["user"],
        organization: data.organization as AuthSession["organization"],
      });
    } catch {
      setError("Unable to reach authentication service");
    } finally {
      setLoading(false);
    }
  }

  return (
    <section data-testid="sentinelx-register-page" className="mx-auto max-w-md space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 shadow-sm">
        <h2 className="text-xl font-semibold text-slate-100">Create SentinelX AI Account</h2>
        <p className="mt-1 text-sm text-slate-400">
          Provision an isolated tenant organization and initial administrator account.
        </p>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-4">
          <div>
            <label htmlFor="register-fullname" className="block text-xs font-medium text-slate-300">
              Full Name
            </label>
            <input
              id="register-fullname"
              data-testid="register-fullname-input"
              type="text"
              required
              placeholder="Alex Mercer"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
            />
          </div>

          <div>
            <label htmlFor="register-email" className="block text-xs font-medium text-slate-300">
              Work Email
            </label>
            <input
              id="register-email"
              data-testid="register-email-input"
              type="email"
              required
              placeholder="admin@acme.test"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
            />
          </div>

          <div>
            <label htmlFor="register-password" className="block text-xs font-medium text-slate-300">
              Password
            </label>
            <input
              id="register-password"
              data-testid="register-password-input"
              type="password"
              required
              minLength={8}
              placeholder="Minimum 8 characters"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
            />
          </div>

          <div>
            <label htmlFor="register-org" className="block text-xs font-medium text-slate-300">
              Organization Name (Optional)
            </label>
            <input
              id="register-org"
              data-testid="register-org-input"
              type="text"
              placeholder="Acme Security Operations"
              value={organizationName}
              onChange={(e) => setOrganizationName(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
            />
          </div>

          {error && (
            <p data-testid="register-error-message" className="text-sm text-rose-400">
              {error}
            </p>
          )}

          <div className="flex items-center justify-between gap-3 pt-1">
            <button
              type="submit"
              disabled={loading}
              data-testid="register-submit-button"
              className="rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
            >
              {loading ? "Creating Account..." : "Create Account"}
            </button>
            {onSwitchToLogin && (
              <button
                type="button"
                data-testid="goto-login-button"
                onClick={onSwitchToLogin}
                className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
              >
                Already have an account? Sign In
              </button>
            )}
          </div>
        </form>
      </div>
    </section>
  );
}
