import { useEffect, useState } from "react";
import { api } from "../api.js";

const WHY = {
  "tls.https": "Without HTTPS, anyone on the same network can read or change what visitors send and receive.",
  "hdr.csp": "Tells browsers which scripts may run, which limits the damage from injected code.",
  "hdr.hsts": "Tells browsers to always use HTTPS for your site, even if someone types http://.",
  "hdr.xfo": "Stops other sites from putting yours in a hidden frame to trick visitors into clicking (clickjacking).",
  "tls.expiry": "An expired certificate makes browsers show a scary warning and stops secure connections.",
  "tls.protocol": "Old TLS versions have known weaknesses. TLS 1.2 or newer is the baseline.",
  "disclosure.banner": "Announcing exact software versions helps attackers pick targets. We treat it as a hint, never as proof of a problem.",
};

export default function HowPage() {
  const [data, setData] = useState(null);
  useEffect(() => { api.scoring().then(setData).catch(() => {}); }, []);
  return (
    <div className="page">
      <h1>How the score works</h1>
      <p className="lede">A teaching score from 0 to 100, built from seven checks. It's a starting point for learning, not a verdict on whether a site is safe.</p>
      {data && (
        <>
          <ul className="weights">
            {data.checks.map((c) => (
              <li key={c.id}>
                <div className="w">{c.weight}</div>
                <div><h3>{c.title}</h3><p>{WHY[c.id]}</p></div>
              </li>
            ))}
          </ul>
          <h2>Coverage and "couldn't check"</h2>
          <p>
            Sometimes a check can't run, for example when the site times out. We never count that as a pass. Instead,
            the score is calculated from the checks we could assess, and <strong>coverage</strong> shows how much of the
            full picture that was. If coverage is below {Math.round(data.min_coverage * 100)}%, we don't give a grade at all.
          </p>
          <h2>Grades</h2>
          <p>{data.grades.map((g) => `${g.grade} (${g.min_score}+)`).join(", ")}</p>
          <p className="muted">Scoring version {data.scheme_version}. Reports remember the version they used.</p>
        </>
      )}
    </div>
  );
}
