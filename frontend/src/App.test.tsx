import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import App from "./App";

describe("App", () => {
  it("asks for the API token first and forgets it on 401", async () => {
    vi.stubGlobal("fetch", () => Promise.resolve(new Response(JSON.stringify({ detail: "bad token" }), { status: 401 })));
    render(
      <MemoryRouter>
        <App />
      </MemoryRouter>,
    );
    await userEvent.type(screen.getByLabelText("Token"), "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Continue" }));
    expect(await screen.findByRole("heading", { name: "API token" })).toBeInTheDocument();
    expect(sessionStorage.getItem("revagent.token")).toBeNull();
  });
});
