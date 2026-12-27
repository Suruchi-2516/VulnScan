import { useState } from "react";
import { api } from "../api.js";
import { useAuth } from "../auth.jsx";
import { go } from "../router.js";

export default function ScanPage({ initialUrl }) {
  const { user } = useAuth();
  const [url, setUrl] = useState(initialUrl);
  const [owns, setOwns] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  async function submit(e) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const { id } = await api.startScan(url.trim());
      go(`/scan/${id}`);
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <div className="page">
      <h1>How well protected is your website?</h1>
      <p className="lede">
        Enter your site's address. In under a minute you get a plain-language report: what's set up well, what isn't,
        and the exact lines to add to fix it.
      </p>

      <form onSubmit={submit} className="scan-form" noValidate>
        <label htmlFor="url">Website address</label>
        <div className="row">
          <input id="url" name="url" type="text" inputMode="url" autoComplete="url" autoCapitalize="off" spellCheck="false"
                 placeholder="example.com" value={url} onChange={(e) => setUrl(e.target.value)}
                 aria-describedby={error ? "scan-error" : undefined} aria-invalid={error ? "true" : undefined} required />
          <button type="submit" className="primary" disabled={busy || !url.trim() || !owns}>
            {busy ? "Starting…" : "Scan website"}
          </button>
        </div>
        <label className="check">
          <input type="checkbox" checked={owns} onChange={(e) => setOwns(e.target.checked)} />
          <span>I own this website or have permission to scan it.</span>
        </label>
        {error && <p id="scan-error" className="error" role="alert">{error}</p>}
      </form>

      <section className="plain">
        <h2>What we look at</h2>
        <p>
          Only what any visitor's browser already sees: whether the site uses HTTPS with a valid certificate, which
          security headers it sends, and whether it announces software versions it doesn't need to. We never try to
          log in, guess passwords or break anything.
        </p>
        {!user && (
          <p>
            <a href="#/register">Create a free account</a> to keep your reports and watch your score improve over time.
          </p>
        )}
      </section>
    </div>
  );
}
