import { useState } from "react";

export function StatusMark({ status }) {
  return (
    <svg className={`mark mark-${status}`} width="22" height="22" viewBox="0 0 22 22" aria-hidden="true">
      <circle cx="11" cy="11" r="9.5" />
      {status === "pass" && <path d="M6.5 11.5l3 3 6-6.5" />}
      {status === "fail" && <path d="M7.5 7.5l7 7M14.5 7.5l-7 7" />}
      {status === "unknown" && <path d="M8.6 8.8c0-1.5 1.2-2.3 2.5-2.3s2.4.8 2.4 2.1c0 1.7-2.2 1.8-2.2 3.4M11.2 15.4v.2" />}
    </svg>
  );
}

export function CodeBlock({ text }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      /* clipboard blocked: the text is still selectable */
    }
  };
  return (
    <div className="code">
      <pre><code>{text}</code></pre>
      <button type="button" className="copy" onClick={copy}>
        <span aria-live="polite">{copied ? "Copied" : "Copy"}</span>
      </button>
    </div>
  );
}

const WORD = { pass: "Passed", fail: "Failed", unknown: "Couldn't check" };

export function FindingSection({ heading, intro, findings, titles, status }) {
  if (!findings.length) return null;
  return (
    <section className="findings" aria-labelledby={`h-${status}`}>
      <h2 id={`h-${status}`}>{heading} <span className="count">{findings.length}</span></h2>
      {intro && <p className="muted">{intro}</p>}
      <ul>
        {findings.map((f) => (
          <li key={f.check_id} className={`finding finding-${status}`}>
            <StatusMark status={status} />
            <div>
              <h3>{titles[f.check_id] || f.check_id} <span className="sr-only">: {WORD[status]}</span></h3>
              <p className="evidence">{f.evidence}</p>
              {status === "fail" && f.remediation && (
                <>
                  <p className="fix-label">How to fix</p>
                  <CodeBlock text={f.remediation} />
                </>
              )}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
