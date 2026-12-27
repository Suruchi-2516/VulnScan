import { useEffect, useState } from "react";
import { api } from "../api.js";
import { useAuth } from "../auth.jsx";
import TrendChart from "../components/TrendChart.jsx";
import { formatTime, go } from "../router.js";

export default function HistoryPage() {
  const { user, setUser } = useAuth();
  const [host, setHost] = useState("");
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [pw, setPw] = useState("");
  const [delErr, setDelErr] = useState(null);

  const load = (h) => api.history(h).then(setData).catch((e) => setError(e.message));
  useEffect(() => { if (user) load(host); }, [user, host]);

  if (user === undefined) return <div className="page"><p className="muted">Loading…</p></div>;
  if (!user)
    return (
      <div className="page">
        <h1>Your scan history</h1>
        <p>Log in to see your past reports and how your score changes over time.</p>
        <p><a className="button primary" href="#/login">Log in</a> <a className="button" href="#/register">Create account</a></p>
      </div>
    );
  if (error) return <div className="page"><h1>Your scan history</h1><p className="error" role="alert">{error}</p></div>;
  if (!data) return <div className="page"><p className="muted">Loading…</p></div>;

  const remove = async (id) => { await api.deleteScan(id); load(host); };
  const deleteAccount = async (e) => {
    e.preventDefault();
    setDelErr(null);
    try { await api.deleteAccount(pw); setUser(null); go("/"); } catch (err) { setDelErr(err.message); }
  };

  return (
    <div className="page">
      <h1>Your scan history</h1>
      {data.hosts.length === 0 ? (
        <p>You haven't scanned anything yet. <a href="#/">Scan your first website</a>, and it will show up here with a score trend.</p>
      ) : (
        <>
          <div className="filter">
            <label htmlFor="host">Show</label>
            <select id="host" value={host} onChange={(e) => setHost(e.target.value)}>
              <option value="">All websites</option>
              {data.hosts.map((h) => <option key={h} value={h}>{h}</option>)}
            </select>
          </div>
          {host && <TrendChart scans={data.scans} />}
          <ul className="history">
            {data.scans.map((s) => (
              <li key={s.id}>
                <div>
                  <a href={`#/scan/${s.id}`}>{s.target}</a>
                  <div className="muted">{formatTime(s.finished_at || s.created_at)}</div>
                </div>
                <div className="result">
                  {s.status === "completed" ? (s.score == null ? <span className="muted">No grade</span> : <strong className={`grade-chip tone-${s.score >= 80 ? "good" : s.score >= 60 ? "mid" : "bad"}`}>{s.score} · {s.grade}</strong>)
                    : s.status === "failed" ? <span className="muted">Didn't finish</span> : <span className="muted">In progress</span>}
                </div>
                <button className="link" onClick={() => remove(s.id)} aria-label={`Delete report for ${s.target}`}>Delete</button>
              </li>
            ))}
          </ul>
          {!host && <p className="muted">Pick a website above to see how its score has changed.</p>}
        </>
      )}

      <details className="account">
        <summary>Delete my account</summary>
        <form onSubmit={deleteAccount}>
          <p>This permanently deletes your account and every saved report.</p>
          <label htmlFor="pw">Confirm with your password</label>
          <input id="pw" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} required />
          {delErr && <p className="error" role="alert">{delErr}</p>}
          <button className="danger" type="submit">Delete account</button>
        </form>
      </details>
    </div>
  );
}
