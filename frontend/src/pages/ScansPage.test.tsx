import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { tokenStore } from "../api/client";
import { ScansPage } from "./ScansPage";

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));

describe("ScansPage", () => {
  it("lists scans with counts by kind", async () => {
    tokenStore.set("t");
    vi.stubGlobal("fetch", () =>
      json([{ id: 3, repository: "shopcart", mode: "full", status: "succeeded", head_sha: "abc123def4567", patch_sha256: null, findings: { tool: 8, ai: 2 }, provider: "mock", model: null, duration_ms: 7000, started_at: null }]),
    );
    render(
      <MemoryRouter>
        <ScansPage />
      </MemoryRouter>,
    );
    expect(await screen.findByRole("link", { name: "#3" })).toHaveAttribute("href", "/scans/3");
    expect(screen.getByText("tool 8 · ai 2")).toBeInTheDocument();
  });

  it("needs a repository or a patch, and shows API errors", async () => {
    tokenStore.set("t");
    const fetchMock = vi.fn((_url: string, init?: RequestInit) =>
      init?.method === "POST" ? json({ detail: "repo_path must be an existing directory under ALLOWED_REPO_ROOTS" }, 400) : json([]),
    );
    vi.stubGlobal("fetch", fetchMock);
    render(
      <MemoryRouter>
        <ScansPage />
      </MemoryRouter>,
    );
    await userEvent.click(await screen.findByRole("button", { name: "Start scan" }));
    expect(screen.getByRole("alert")).toHaveTextContent("Give a repository path, a patch file, or both.");
    await userEvent.type(screen.getByLabelText(/Repository path/), "/etc");
    await userEvent.click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByText(/ALLOWED_REPO_ROOTS/, { selector: "[role=alert]" })).toBeInTheDocument();
    const body = JSON.parse(String(fetchMock.mock.calls.find(([, i]) => i?.method === "POST")?.[1]?.body));
    expect(body).toEqual({ repo_path: "/etc", base_ref: null, tools: ["ruff", "bandit", "pytest"], ai: "mock" });
  });
});
