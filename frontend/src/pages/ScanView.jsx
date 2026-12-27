import { useEffect, useState } from "react";
import { api } from "../api.js";
import { useAuth } from "../auth.jsx";
import Gauge from "../components/Gauge.jsx";
import { FindingSection } from "../components/Findings.jsx";
import { formatTime, go } from "../router.js";

function Progress({ status, seconds }) {
  return (
    <div className="page">
      <h1>{status === "running" ? "Checking the site…" : "Waiting for a free scanner…"}</h1>
      <div className="progress" role="progressbar" aria-label="Scan in progress"><span /></div>
      <p className="muted" aria-live="polite">
        {status === "running"
          ? "Looking at the certificate, the security headers and what the server reveals about itself."
          : "Your scan is in the queue and will start in a moment."}{" "}
        ({seconds}s)
      </p>
      {seconds > 60 && <p>This is taking longer than usual. Bookmark this page and come back, your report will be saved at this address.</p>}
    </div>
  );
}

function Message({ title, children }) {
  return (
    <div className="page">
      <h1>{title}</h1>
      {children}
      <p><a className="button" href="#/">Scan another website</a></p>
    </div>
  );
}

export default function ScanView({ id }) {
  const { user } = useAuth();
  const [status, setStatus] = useState(null);
  const [full, setFull] = useState(null);
  const [missing, setMissing] = useState(false);
  const [netErr, setNetErr] = useState(null);
  const [seconds, setSeconds] = useState(0);
  const [confirmDelete, setConfirmDelete] = useState(false);

  // Poll the status endpoint every 2 seconds until the scan is finished.
  useEffect(() => {
    let cancelled = false, timer, failures = 0;
    async function tick() {
      try {
        const s = await api.scanStatus(id);
        if (cancelled) return;
        failures = 0;
        setNetErr(null);
        setStatus(s);
        if (s.status === "completed") {
          const detail = await api.scan(id);
          if (!cancelled) setFull(detail);
          return;
        }
        if (s.status === "failed") return;
        timer = setTimeout(tick, 2000);
      } catch (e) {
        if (cancelled) return;
        if (e.status === 404) return setMissing(true);
        failures += 1;
        if (failures >= 5) return setNetErr(e.message);
        const wait = e.status === 429 && e.retryAfter ? e.retryAfter * 1000 : Math.min(2000 * 2 ** failures, 10000);
        timer = setTimeout(tick, wait);
      }
    }
    tick();
    return () => { cancelled = true; clearTimeout(timer); };
  }, [id]);

  useEffect(() => {
    if (full || missing || status?.status === "failed") return;
    const t = setInterval(() => setSeconds((s) => s + 1), 1000);
    return () => clearInterval(t);
  }, [full, missing, status]);

  if (missing) return <Message title="We couldn't find that report"><p>The link may be wrong, or the report was deleted.</p></Message>;
  if (netErr) return <Message title="Lost contact with the server"><p>{netErr}</p><p><button onClick={() => location.reload()}>Try again</button></p></Message>;
  if (!status) return <div className="page"><p className="muted" aria-live="polite">Loading…</p></div>;
  if (status.status === "failed")
    return <Message title="The scan couldn't finish"><p className="error-text">{status.error?.message}</p></Message>;
  if (status.status !== "completed" || !full) return <Progress status={status.status} seconds={seconds} />;

  const r = full.report;
  const by = (s) => r.findings.filter((f) => f.status === s);
  const cov = r.coverage;
  const pct = Math.round(cov.ratio * 100);
  const remove = async () => { await api.deleteScan(id); go(user ? "/history" : "/"); };

  return (
    <div className="page report">
      <p className="muted">Security health report</p>
      <h1 className="target">{r.target}</h1>
      <p className="muted">
        Checked {formatTime(r.observed_at || r.processed_at)}
        {r.final_url && r.final_url.replace(/\/$/, "") !== r.target.replace(/\/$/, "") && <> · ended at <span className="wrap">{r.final_url}</span> after redirects</>}
      </p>

      <div className="summary">
        <Gauge score={r.score} grade={r.grade} />
        <dl className="facts">
          <div><dt>Passed</dt><dd>{r.summary.pass}</dd></div>
          <div><dt>Failed</dt><dd>{r.summary.fail}</dd></div>
          <div><dt>Couldn't check</dt><dd>{r.summary.unknown}</dd></div>
          <div className="coverage">
            <dt>Coverage</dt>
            <dd>
              {pct}% <span className="muted">({cov.assessed_checks} of {cov.total_checks} checks)</span>
              <span className="coverage-bar" aria-hidden="true"><span style={{ width: `${pct}%` }} /></span>
            </dd>
          </div>
        </dl>
      </div>
      {r.grade === "N/A" ? (
        <p className="note">No grade was given: too few checks could be assessed to be fair. Try again in a moment.</p>
      ) : (
        <p className="note">The score only counts checks we could assess. Anything we couldn't check is left out of the score and shown under coverage, never counted as a pass.</p>
      )}

      <div className="actions">
        <a className="button primary" href={`/api/scan/${id}/report.pdf`} download>Download PDF</a>
        <a className="button" href={`#/?url=${encodeURIComponent(r.target)}`}>Scan again</a>
        {!confirmDelete ? (
          <button className="link" onClick={() => setConfirmDelete(true)}>Delete this report</button>
        ) : (
          <span className="confirm">Delete permanently? <button className="danger" onClick={remove}>Yes, delete</button> <button className="link" onClick={() => setConfirmDelete(false)}>Keep it</button></span>
        )}
      </div>

      <FindingSection status="fail" heading="Needs fixing" findings={by("fail")} titles={r.titles} />
      <FindingSection status="unknown" heading="Couldn't check" findings={by("unknown")} titles={r.titles}
                      intro="These were not assessed, so they don't affect your score." />
      <FindingSection status="pass" heading="Looks good" findings={by("pass")} titles={r.titles} />

      {user ? (
        <p className="muted">This report is saved in your <a href="#/history">history</a>.</p>
      ) : (
        <p className="muted">
          Anyone with this page's address can read this report. <a href="#/register">Create an account</a> to keep a private history and see your score improve.
        </p>
      )}
    </div>
  );
}
