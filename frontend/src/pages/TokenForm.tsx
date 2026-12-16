import { useState } from "react";
import { tokenStore } from "../api/client";

export function TokenForm({ onSaved }: { onSaved: () => void }) {
  const [token, setToken] = useState("");
  return (
    <form
      className="card narrow"
      onSubmit={(e) => {
        e.preventDefault();
        if (!token.trim()) return;
        tokenStore.set(token.trim());
        onSaved();
      }}
    >
      <h1>API token</h1>
      <p className="muted">
        The API is single-tenant and protected by the <code>API_TOKEN</code> set on the server. The token is kept in this
        tab only.
      </p>
      <label htmlFor="token">Token</label>
      <input id="token" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} />
      <button type="submit" className="btn btn-primary" disabled={!token.trim()}>
        Continue
      </button>
    </form>
  );
}
