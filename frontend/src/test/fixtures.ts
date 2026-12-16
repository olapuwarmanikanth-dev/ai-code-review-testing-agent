import type { Finding, ScanDocument } from "../api/types";

const decision = { status: "open" as const, note: null, edited_text: null, decided_by: null };

export function finding(over: Partial<Finding>): Finding {
  return {
    id: 1,
    kind: "tool",
    rule_id: "ruff:B006",
    category: "bug",
    severity: "medium",
    confidence: "high",
    confirmed: false,
    title: "Mutable default argument",
    location: { path: "shopcart/pricing.py", start_line: 30, end_line: 30, scope: "line" },
    evidence: "def bulk_discount(lines, thresholds=[]):",
    explanation: "",
    impact: "",
    reproduction: "",
    fingerprint: "sha256:x",
    tool: "ruff",
    flags: [],
    extra: {},
    baseline_status: null,
    decision,
    ...over,
  };
}

export const DOC: ScanDocument = {
  schema_version: 1,
  scan: {
    id: 7,
    status: "succeeded",
    mode: "full",
    repository: { name: "shopcart", kind: "local", location: "/repos/shopcart" },
    head_sha: "a".repeat(40),
    provider: "mock",
    model: "mock-scripted",
    input_tokens: 1000,
    output_tokens: 200,
    cost_usd: null,
    ai_dropped: { "file not in scan": 1, "line out of range": 2 },
    summary: "<img src=x onerror=alert(1)>",
    duration_ms: 7600,
  },
  files: { scanned: 10, skipped: [{ path: ".env", reason: "secret", detail: null }] },
  tool_runs: [
    { tool: "ruff", version: "0.17.7", argv: [["ruff", "check", "."]], sandbox: "local", status: "findings", exit_code: 1, duration_ms: 90, skip_reason: null },
  ],
  findings: [
    finding({ id: 1 }),
    finding({
      id: 2,
      kind: "tool",
      rule_id: "pytest:failure",
      confirmed: true,
      severity: "high",
      title: "test_coupon_can_only_be_used_once failed",
      location: { path: "tests/test_pricing.py", start_line: 16, end_line: 16, scope: "line" },
    }),
    finding({
      id: 3,
      kind: "ai",
      rule_id: "ai.bug",
      severity: "high",
      confidence: "medium",
      title: "apply_coupon never marks the coupon as used",
      location: { path: "shopcart/pricing.py", start_line: 23, end_line: 27, scope: "line" },
      flags: ["claimed_confirmed"],
    }),
  ],
  fixed_since_baseline: [],
  suggested_tests: [
    {
      id: 11,
      target: { path: "shopcart/pricing.py", symbol: "apply_coupon", start_line: null },
      kind: "unit",
      title: "A coupon applied twice only discounts once",
      rationale: "Pins the reuse bug.",
      code: "def test_x():\n    assert True\n",
      language: "python",
      label: "SUGGESTION - not run",
      decision,
    },
  ],
};
