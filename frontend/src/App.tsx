import { useEffect, useState } from "react";
import { Link, Route, Routes } from "react-router-dom";
import { setUnauthorizedHandler, tokenStore } from "./api/client";
import { ScanPage } from "./pages/ScanPage";
import { ScansPage } from "./pages/ScansPage";
import { TokenForm } from "./pages/TokenForm";

export default function App() {
  const [hasToken, setHasToken] = useState(() => Boolean(tokenStore.get()));
  useEffect(() => {
    setUnauthorizedHandler(() => setHasToken(false));
    return () => setUnauthorizedHandler(null);
  }, []);

  return (
    <div className="app app-single">
      <a href="#main" className="skip-link">
        Skip to content
      </a>
      <header className="topbar">
        <Link to="/" className="brand">
          revagent
        </Link>
        <span className="muted small">Deterministic checks first · AI suggestions need human review · never changes code</span>
        {hasToken && (
          <button
            type="button"
            className="btn btn-ghost topbar-user"
            onClick={() => {
              tokenStore.clear();
              setHasToken(false);
            }}
          >
            Forget token
          </button>
        )}
      </header>
      <main id="main" className="content" tabIndex={-1}>
        {!hasToken ? (
          <TokenForm onSaved={() => setHasToken(true)} />
        ) : (
          <Routes>
            <Route path="/" element={<ScansPage />} />
            <Route path="/scans/:id" element={<ScanPage />} />
            <Route path="*" element={<p>Page not found. <Link to="/">Back to scans</Link></p>} />
          </Routes>
        )}
        <footer className="app-credit">
          Created and maintained by Manikanth Olapuwar ·{" "}
          <a href="https://github.com/olapuwarmanikanth-dev/ai-code-review-testing-agent">Source on GitHub</a> · MIT License
        </footer>
      </main>
    </div>
  );
}
