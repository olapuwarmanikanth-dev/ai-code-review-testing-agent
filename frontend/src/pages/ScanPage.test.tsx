import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { tokenStore } from "../api/client";
import { DOC } from "../test/fixtures";
import { ScanPage } from "./ScanPage";

function json(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
}

function renderPage(fetchImpl: (url: string, init?: RequestInit) => Promise<Response>) {
  tokenStore.set("t");
  const fetchMock = vi.fn(fetchImpl);
  vi.stubGlobal("fetch", fetchMock);
  render(
    <MemoryRouter initialEntries={["/scans/7"]}>
      <Routes>
        <Route path="/scans/:id" element={<ScanPage />} />
      </Routes>
    </MemoryRouter>,
  );
  return fetchMock;
}

describe("ScanPage", () => {
  it("separates confirmed failures, tool findings and AI suggestions", async () => {
    renderPage(() => json(DOC));
    const confirmed = await screen.findByRole("region", { name: /Confirmed failures \(1\)/ });
    expect(within(confirmed).getByText(/test_coupon_can_only_be_used_once/)).toBeInTheDocument();
    const ai = screen.getByRole("region", { name: /AI suggestions \(1\)/ });
    expect(within(ai).getByText(/Suggestions require human review/)).toBeInTheDocument();
    expect(within(ai).getByText(/model claimed confirmed \(ignored\)/)).toBeInTheDocument();
    expect(screen.getByRole("region", { name: /Tool findings \(1\)/ })).toBeInTheDocument();
    expect(screen.getByText(/1 file not in scan, 2 line out of range/)).toBeInTheDocument();
    expect(screen.getByText("SUGGESTION - not run")).toBeInTheDocument();
  });

  it("renders repository and model text as text, never as HTML", async () => {
    renderPage(() => json(DOC));
    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
  });

  it("records a decision and reloads", async () => {
    const fetchMock = renderPage((_url, init) =>
      init?.method === "POST" ? json({ id: 1, status: "dismissed", decided_by: "api" }) : json(DOC),
    );
    const card = await screen.findByRole("article", { name: "Mutable default argument" });
    await userEvent.click(within(card).getByRole("button", { name: "Dismiss" }));
    const call = fetchMock.mock.calls.find(([, init]) => init?.method === "POST");
    expect(call?.[0]).toBe("/api/v1/findings/1/decision");
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ status: "dismissed" });
    expect(new Headers(call?.[1]?.headers).get("Authorization")).toBe("Bearer t");
    expect(fetchMock.mock.calls.filter(([, init]) => !init?.method).length).toBeGreaterThanOrEqual(2);
  });

  it("edits a suggested test", async () => {
    const fetchMock = renderPage((_url, init) => (init?.method === "POST" ? json({}) : json(DOC)));
    const card = await screen.findByRole("article", { name: /applied twice/ });
    await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
    const box = within(card).getByLabelText("Edited text");
    await userEvent.clear(box);
    await userEvent.type(box, "def test_y(): pass");
    await userEvent.click(within(card).getByRole("button", { name: "Save edit" }));
    const call = fetchMock.mock.calls.find(([, init]) => init?.method === "POST");
    expect(call?.[0]).toBe("/api/v1/suggested-tests/11/decision");
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ status: "edited", edited_text: "def test_y(): pass" });
  });

  it("shows a running scan and a failed scan", async () => {
    renderPage(() => json({ scan: { id: 7, status: "failed", mode: "patch", error: "ScanInputError: unsafe path" } }));
    expect(await screen.findByRole("alert")).toHaveTextContent("unsafe path");
  });
});
