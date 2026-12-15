import { FormEvent, useState } from "react";
import type { AuthSession } from "./authTypes";

interface LoginPageProps {
  onAuthenticated?: (session: AuthSession) => void;
  onSwitchToRegister?: () => void;
}

export function LoginPage({ onAuthenticated, onSwitchToRegister }: LoginPageProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email,
          password,
          mfa_code: mfaCode || undefined,
          device_name: "SentinelX Web Console",
        }),
      });
      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) {
        setError(typeof data.detail === "string" ? data.detail : "Invalid credentials");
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
    <section data-testid="sentinelx-login-page" className="mx-auto max-w-md space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 shadow-sm">
        <h2 className="text-xl font-semibold text-slate-100">Sign In to SentinelX AI</h2>
        <p className="mt-1 text-sm text-slate-400">
          Authenticate with your tenant credentials and optional TOTP MFA code.
        </p>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-4">
          <div>
            <label htmlFor="login-email" className="block text-xs font-medium text-slate-300">
              Work Email
            </label>
            <input
              id="login-email"
              data-testid="login-email-input"
              type="email"
              required
              placeholder="analyst@acme.test"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
            />
          </div>

          <div>
            <label htmlFor="login-password" className="block text-xs font-medium text-slate-300">
              Password
            </label>
            <input
              id="login-password"
              data-testid="login-password-input"
              type="password"
              required
              minLength={8}
              placeholder="Enter password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
            />
          </div>

          <div>
            <label htmlFor="login-mfa" className="block text-xs font-medium text-slate-300">
              MFA Code (Optional)
            </label>
            <input
              id="login-mfa"
              data-testid="login-mfa-input"
              type="text"
              placeholder="6-digit TOTP code"
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
            />
          </div>

          {error && (
            <p data-testid="login-error-message" className="text-sm text-rose-400">
              {error}
            </p>
          )}

          <div className="flex items-center justify-between gap-3 pt-1">
            <button
              type="submit"
              disabled={loading}
              data-testid="login-submit-button"
              className="rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
            >
              {loading ? "Signing In..." : "Sign In"}
            </button>
            {onSwitchToRegister && (
              <button
                type="button"
                data-testid="goto-register-button"
                onClick={onSwitchToRegister}
                className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
              >
                Need an account? Register
              </button>
            )}
          </div>
        </form>
      </div>
    </section>
  );
}
