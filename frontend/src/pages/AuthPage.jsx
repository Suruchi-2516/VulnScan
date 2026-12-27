import { useState } from "react";
import { api } from "../api.js";
import { useAuth } from "../auth.jsx";
import { go } from "../router.js";

export default function AuthPage({ mode }) {
  const { setUser } = useAuth();
  const register = mode === "register";
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const { user } = await (register ? api.register : api.login)(email, password);
      setUser(user);
      go("/history");
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <div className="page narrow">
      <h1>{register ? "Create your account" : "Log in"}</h1>
      <p className="muted">{register ? "Keep your reports private and track your score over time." : "See your saved reports and score history."}</p>
      <form onSubmit={submit} className="stack">
        <label htmlFor="email">Email address</label>
        <input id="email" type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        <label htmlFor="password">Password</label>
        <input id="password" type="password" autoComplete={register ? "new-password" : "current-password"} value={password}
               onChange={(e) => setPassword(e.target.value)} minLength={register ? 10 : undefined} required
               aria-describedby={register ? "pw-hint" : undefined} />
        {register && <p id="pw-hint" className="muted">At least 10 characters. A few random words make a strong password.</p>}
        {error && <p className="error" role="alert">{error}</p>}
        <button className="primary" type="submit" disabled={busy}>{busy ? "Please wait…" : register ? "Create account" : "Log in"}</button>
      </form>
      <p>{register ? <>Already have an account? <a href="#/login">Log in</a></> : <>New here? <a href="#/register">Create an account</a></>}</p>
    </div>
  );
}
