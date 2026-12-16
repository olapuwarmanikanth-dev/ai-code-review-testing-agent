import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ApiError, post, request, upload } from "../api/client";
import type { ScanSummary } from "../api/types";
import { Empty, ErrorState, Loading, StatusBadge } from "../components/States";
import { useAsync } from "../hooks/useAsync";

const TOOLS = ["ruff", "ruff-format", "bandit", "mypy", "pytest"] as const;

export function ScansPage() {
  const scans = useAsync(() => request<ScanSummary[]>("/api/v1/scans"), []);
  return (
    <>
      <h1>Scans</h1>
      <NewScan onCreated={scans.reload} />
      <section aria-labelledby="history">
        <h2 id="history">History</h2>
        {scans.error && <ErrorState message={scans.error} onRetry={scans.reload} />}
        {scans.loading && !scans.data && <Loading />}
        {scans.data && scans.data.length === 0 && (
          <Empty title="No scans yet">Start one above, or run `revagent scan` against the same database.</Empty>
        )}
        {scans.data && scans.data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Scan</th>
                  <th scope="col">Repository</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Status</th>
                  <th scope="col">Commit / patch</th>
                  <th scope="col">Findings</th>
                  <th scope="col">AI</th>
                  <th scope="col">Time</th>
                </tr>
              </thead>
              <tbody>
                {scans.data.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <Link to={`/scans/${s.id}`}>#{s.id}</Link>
                    </td>
                    <td>{s.repository}</td>
                    <td>{s.mode}</td>
                    <td>
                      <StatusBadge status={s.status} />
                    </td>
                    <td className="mono small">{(s.head_sha ?? s.patch_sha256 ?? "—").slice(0, 12)}</td>
                    <td className="small">
                      {Object.entries(s.findings)
                        .map(([k, n]) => `${k.replace("_", " ")} ${n}`)
                        .join(" · ") || "none"}
                    </td>
                    <td className="small">{s.provider ? `${s.provider}${s.model ? ` / ${s.model}` : ""}` : "off"}</td>
                    <td className="small">{(s.duration_ms / 1000).toFixed(1)} s</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function NewScan({ onCreated }: { onCreated: () => void }) {
  const navigate = useNavigate();
  const [repoPath, setRepoPath] = useState("");
  const [baseRef, setBaseRef] = useState("");
  const [patch, setPatch] = useState<File | null>(null);
  const [tools, setTools] = useState<string[]>(["ruff", "bandit", "pytest"]);
  const [ai, setAi] = useState("mock");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!repoPath.trim() && !patch) {
      setError("Give a repository path, a patch file, or both.");
      return;
    }
    setBusy(true);
    try {
      let created: { id: number };
      if (patch) {
        const form = new FormData();
        form.set("patch", patch);
        if (repoPath.trim()) form.set("repo_path", repoPath.trim());
        form.set("tools", JSON.stringify(tools));
        form.set("ai", ai);
        created = await upload<{ id: number }>("/api/v1/scans", form);
      } else {
        created = await post<{ id: number }>("/api/v1/scans", {
          repo_path: repoPath.trim(),
          base_ref: baseRef.trim() || null,
          tools,
          ai,
        });
      }
      onCreated();
      navigate(`/scans/${created.id}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="card" onSubmit={submit} aria-labelledby="new-scan">
      <h2 id="new-scan">New scan</h2>
      <div className="grid-2">
        <div>
          <label htmlFor="repo">Repository path on the server</label>
          <input id="repo" value={repoPath} onChange={(e) => setRepoPath(e.target.value)} placeholder="/repos/shopcart" />
          <p className="muted small">Must be under ALLOWED_REPO_ROOTS.</p>
        </div>
        <div>
          <label htmlFor="base">Base ref (optional, diff mode)</label>
          <input id="base" value={baseRef} onChange={(e) => setBaseRef(e.target.value)} placeholder="main" disabled={!!patch} />
        </div>
        <div>
          <label htmlFor="patch">Patch file (optional)</label>
          <input id="patch" type="file" accept=".patch,.diff,text/x-diff" onChange={(e) => setPatch(e.target.files?.[0] ?? null)} />
        </div>
        <div>
          <label htmlFor="ai">AI review</label>
          <select id="ai" value={ai} onChange={(e) => setAi(e.target.value)}>
            <option value="off">off</option>
            <option value="mock">mock (no model)</option>
            <option value="anthropic">anthropic (needs a key on the server)</option>
          </select>
        </div>
      </div>
      <fieldset>
        <legend>Tools (fixed allowlist)</legend>
        {TOOLS.map((t) => (
          <label key={t} className="check">
            <input
              type="checkbox"
              checked={tools.includes(t)}
              onChange={(e) => setTools((cur) => (e.target.checked ? [...cur, t] : cur.filter((x) => x !== t)))}
            />
            {t}
          </label>
        ))}
      </fieldset>
      {error && (
        <p className="notice notice-warn" role="alert">
          {error}
        </p>
      )}
      <button type="submit" className="btn btn-primary" disabled={busy}>
        {busy ? "Starting…" : "Start scan"}
      </button>
    </form>
  );
}
