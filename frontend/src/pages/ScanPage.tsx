import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApiError, del, download, post, request } from "../api/client";
import type { DecisionStatus, Finding, ScanDocument, ScanResponse, SuggestedTest } from "../api/types";
import { ErrorState, Loading, Notice, StatusBadge } from "../components/States";
import { useAsync } from "../hooks/useAsync";

const SECTIONS: { key: string; title: string; blurb: string }[] = [
  { key: "confirmed", title: "Confirmed failures", blurb: "Reproduced by a deterministic tool (a failing test)." },
  { key: "tool", title: "Tool findings", blurb: "Reported by linters, type checkers and security lint." },
  { key: "coverage", title: "Coverage gaps in the change", blurb: "Changed lines the tests never executed." },
  { key: "static_rule", title: "Static rules", blurb: "Deterministic pattern matches; the risk is a heuristic." },
  { key: "ai", title: "AI suggestions", blurb: "Validated against the files, but not confirmed. Suggestions require human review." },
];
const SEV = ["critical", "high", "medium", "low", "info"];

const isDoc = (r: ScanResponse): r is ScanDocument => "findings" in r;
const section = (f: Finding) => (f.confirmed ? "confirmed" : f.kind);
const where = (f: Finding) => {
  const { path, start_line, end_line } = f.location;
  if (!path) return "repository-level";
  if (!start_line) return path;
  return `${path}:${start_line}${end_line && end_line !== start_line ? `-${end_line}` : ""}`;
};

export function ScanPage() {
  const id = Number(useParams().id);
  const navigate = useNavigate();
  const scan = useAsync(() => request<ScanResponse>(`/api/v1/scans/${id}`), [id]);
  const pending = scan.data && !isDoc(scan.data) && ["queued", "running"].includes(scan.data.scan.status);
  const reload = scan.reload;

  useEffect(() => {
    if (!pending) return;
    const t = setTimeout(reload, 1500);
    return () => clearTimeout(t);
  }, [pending, reload, scan.data]);

  if (scan.error) return <ErrorState message={scan.error} onRetry={scan.reload} />;
  if (!scan.data) return <Loading />;
  const data = scan.data;
  if (!isDoc(data)) {
    return (
      <>
        <h1>
          Scan #{id} <StatusBadge status={data.scan.status} />
        </h1>
        {data.scan.status === "failed" ? (
          <ErrorState message={data.scan.error ?? "The scan failed."} />
        ) : (
          <Loading label="Scan in progress…" />
        )}
      </>
    );
  }
  return <Report doc={data} onChange={scan.reload} onDeleted={() => navigate("/")} />;
}

function Report({ doc, onChange, onDeleted }: { doc: ScanDocument; onChange: () => void; onDeleted: () => void }) {
  const s = doc.scan;
  const [error, setError] = useState<string | null>(null);
  const dropped = Object.entries(s.ai_dropped ?? {});
  const failing = (fn: () => Promise<unknown>) => () =>
    fn().catch((e: unknown) => setError(e instanceof ApiError ? e.message : String(e)));

  return (
    <>
      <p>
        <Link to="/">← Scans</Link>
      </p>
      <h1>
        Scan #{s.id} · {s.repository?.name} <StatusBadge status={s.status} />
      </h1>
      <dl className="meta">
        <dt>Mode</dt>
        <dd>{s.mode}</dd>
        <dt>Commit / patch</dt>
        <dd className="mono">{s.head_sha ?? s.patch_sha256 ?? "—"}</dd>
        <dt>Files</dt>
        <dd>
          {doc.files.scanned} scanned, {doc.files.skipped.length} skipped
        </dd>
        <dt>AI review</dt>
        <dd>
          {s.provider ?? "off"}
          {s.model ? ` / ${s.model}` : ""} · {s.input_tokens ?? 0} in / {s.output_tokens ?? 0} out tokens
          {s.cost_usd != null ? ` (~$${s.cost_usd.toFixed(4)})` : ""}
        </dd>
        <dt>Duration</dt>
        <dd>{((s.duration_ms ?? 0) / 1000).toFixed(1)} s</dd>
      </dl>
      <div className="actions">
        {(["md", "html", "json", "sarif"] as const).map((fmt) => (
          <button
            key={fmt}
            type="button"
            className="btn"
            onClick={failing(() => download(`/api/v1/scans/${s.id}/report?format=${fmt}`, `scan-${s.id}.${fmt}`))}
          >
            Export {fmt.toUpperCase()}
          </button>
        ))}
        <button
          type="button"
          className="btn btn-danger"
          onClick={failing(async () => {
            if (!window.confirm(`Delete scan #${s.id} and everything stored for it?`)) return;
            await del(`/api/v1/scans/${s.id}`);
            onDeleted();
          })}
        >
          Delete scan
        </button>
      </div>
      {error && <ErrorState message={error} />}
      {dropped.length > 0 && (
        <Notice kind="info">
          Model suggestions discarded by the validator: {dropped.map(([reason, n]) => `${n} ${reason}`).join(", ")}.
        </Notice>
      )}
      {s.summary && (
        <section>
          <h2>Change summary (AI, unverified)</h2>
          <p>{s.summary}</p>
        </section>
      )}
      <ToolRuns doc={doc} />
      {SECTIONS.map(({ key, title, blurb }) => {
        const items = doc.findings
          .filter((f) => section(f) === key)
          .sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
        return (
          <section key={key} aria-labelledby={`sec-${key}`} className={key === "ai" ? "ai-section" : undefined}>
            <h2 id={`sec-${key}`}>
              {title} ({items.length})
            </h2>
            <p className="muted">{blurb}</p>
            {items.map((f) => (
              <FindingCard key={f.id} f={f} onChange={onChange} onError={setError} />
            ))}
          </section>
        );
      })}
      <section aria-labelledby="sec-tests">
        <h2 id="sec-tests">Suggested tests ({doc.suggested_tests.length})</h2>
        <p className="muted">Suggestions only: never written to the repository and never run.</p>
        {doc.suggested_tests.map((t) => (
          <TestCard key={t.id} t={t} onChange={onChange} onError={setError} />
        ))}
      </section>
      {doc.files.skipped.length > 0 && (
        <details>
          <summary>Skipped files ({doc.files.skipped.length})</summary>
          <ul>
            {doc.files.skipped.map((x) => (
              <li key={x.path}>
                <code>{x.path}</code> — {x.reason}
              </li>
            ))}
          </ul>
        </details>
      )}
    </>
  );
}

function ToolRuns({ doc }: { doc: ScanDocument }) {
  return (
    <section aria-labelledby="sec-tools">
      <h2 id="sec-tools">Tool runs</h2>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th scope="col">Tool</th>
              <th scope="col">Version</th>
              <th scope="col">Status</th>
              <th scope="col">Exit</th>
              <th scope="col">Command or reason</th>
            </tr>
          </thead>
          <tbody>
            {doc.tool_runs.map((t) => (
              <tr key={t.tool}>
                <td>{t.tool}</td>
                <td>{t.version ?? "—"}</td>
                <td>
                  <StatusBadge status={t.status} />
                </td>
                <td>{t.exit_code ?? "—"}</td>
                <td className="mono small">{t.argv.map((a) => a.join(" ")).join(" && ") || t.skip_reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function DecisionButtons({
  path,
  current,
  onChange,
  onError,
  editable,
}: {
  path: string;
  current: DecisionStatus;
  onChange: () => void;
  onError: (m: string) => void;
  editable?: string;
}) {
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState(editable ?? "");
  const decide = (status: DecisionStatus, edited_text?: string) =>
    post(path, { status, edited_text })
      .then(() => {
        setEditing(false);
        onChange();
      })
      .catch((e: unknown) => onError(e instanceof Error ? e.message : String(e)));
  return (
    <div className="actions">
      <span className="small">
        Decision: <StatusBadge status={current} />
      </span>
      <button type="button" className="btn" onClick={() => void decide("accepted")} disabled={current === "accepted"}>
        Accept
      </button>
      <button type="button" className="btn" onClick={() => void decide("dismissed")} disabled={current === "dismissed"}>
        Dismiss
      </button>
      {editable !== undefined && (
        <button type="button" className="btn" onClick={() => setEditing((e) => !e)}>
          Edit
        </button>
      )}
      {current !== "open" && (
        <button type="button" className="btn btn-ghost" onClick={() => void decide("open")}>
          Reopen
        </button>
      )}
      {editing && (
        <div className="edit">
          <label className="sr-only" htmlFor={`edit-${path}`}>
            Edited text
          </label>
          <textarea id={`edit-${path}`} rows={8} value={text} onChange={(e) => setText(e.target.value)} />
          <button type="button" className="btn btn-primary" onClick={() => void decide("edited", text)} disabled={!text.trim()}>
            Save edit
          </button>
        </div>
      )}
    </div>
  );
}

function FindingCard({ f, onChange, onError }: { f: Finding; onChange: () => void; onError: (m: string) => void }) {
  const also = f.extra.also_matched_rules as string[] | undefined;
  return (
    <article className={`card finding sev-${f.severity}`} aria-label={f.title}>
      <h3>{f.title}</h3>
      <p className="small">
        <code>{where(f)}</code> · <code>{f.rule_id}</code> · <span className={`sev sev-${f.severity}`}>{f.severity}</span> ·
        confidence {f.confidence}
        {f.baseline_status && ` · ${f.baseline_status}`}
        {f.flags.includes("claimed_confirmed") && " · model claimed confirmed (ignored)"}
      </p>
      {f.explanation && <p>{f.explanation}</p>}
      {f.evidence && <pre className="evidence">{f.evidence}</pre>}
      {f.impact && (
        <p>
          <strong>Impact:</strong> {f.impact}
        </p>
      )}
      {f.reproduction && (
        <p>
          <strong>How to reproduce:</strong> {f.reproduction}
        </p>
      )}
      {also && also.length > 0 && <p className="muted small">Also matched built-in rule(s): {also.join(", ")}</p>}
      <DecisionButtons path={`/api/v1/findings/${f.id}/decision`} current={f.decision.status} onChange={onChange} onError={onError} />
    </article>
  );
}

function TestCard({ t, onChange, onError }: { t: SuggestedTest; onChange: () => void; onError: (m: string) => void }) {
  const code = t.decision.status === "edited" && t.decision.edited_text ? t.decision.edited_text : t.code;
  return (
    <article className="card" aria-label={t.title}>
      <h3>{t.title}</h3>
      <p className="small">
        <span className="badge">{t.label}</span> · {t.kind} · <code>{t.target.path ?? "repository"}</code>
        {t.target.symbol && ` · ${t.target.symbol}`}
      </p>
      <p>{t.rationale}</p>
      <pre className="evidence">{code}</pre>
      <DecisionButtons
        path={`/api/v1/suggested-tests/${t.id}/decision`}
        current={t.decision.status}
        onChange={onChange}
        onError={onError}
        editable={code}
      />
    </article>
  );
}
