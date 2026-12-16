export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Kind = "tool" | "coverage" | "static_rule" | "ai";
export type DecisionStatus = "open" | "accepted" | "dismissed" | "edited";

export interface Decision {
  status: DecisionStatus;
  note: string | null;
  edited_text: string | null;
  decided_by: string | null;
  decided_at?: string;
}

export interface Finding {
  id: number;
  kind: Kind;
  rule_id: string;
  category: string;
  severity: Severity;
  confidence: string;
  confirmed: boolean;
  title: string;
  location: { path: string | null; start_line: number | null; end_line: number | null; scope: string };
  evidence: string;
  explanation: string;
  impact: string;
  reproduction: string;
  fingerprint: string;
  tool: string | null;
  flags: string[];
  extra: Record<string, unknown>;
  baseline_status: "new" | "unchanged" | null;
  decision: Decision;
}

export interface SuggestedTest {
  id: number;
  target: { path: string | null; symbol: string | null; start_line: number | null };
  kind: string;
  title: string;
  rationale: string;
  code: string;
  language: string;
  label: string;
  decision: Decision;
}

export interface ToolRun {
  tool: string;
  version: string | null;
  argv: string[][];
  sandbox: string | null;
  status: string;
  exit_code: number | null;
  duration_ms: number;
  skip_reason: string | null;
}

export interface ScanMeta {
  id: number;
  status: string;
  mode: "full" | "diff" | "patch";
  repository?: { name: string; kind: string; location: string | null };
  head_sha?: string | null;
  base_ref?: string | null;
  patch_sha256?: string | null;
  provider?: string | null;
  model?: string | null;
  input_tokens?: number;
  output_tokens?: number;
  cost_usd?: number | null;
  ai_dropped?: Record<string, number>;
  summary?: string | null;
  duration_ms?: number;
  baseline_scan_id?: number | null;
  error?: string | null;
}

export interface ScanDocument {
  schema_version: number;
  scan: ScanMeta;
  files: { scanned: number; skipped: { path: string; reason: string; detail: string | null }[] };
  tool_runs: ToolRun[];
  findings: Finding[];
  fixed_since_baseline: string[];
  suggested_tests: SuggestedTest[];
}

/** While a scan is queued, running or failed the API returns only its metadata. */
export type ScanResponse = ScanDocument | { scan: ScanMeta };

export interface ScanSummary {
  id: number;
  repository: string | null;
  mode: string;
  status: string;
  head_sha: string | null;
  patch_sha256: string | null;
  findings: Partial<Record<Kind, number>>;
  provider: string | null;
  model: string | null;
  duration_ms: number;
  started_at: string | null;
}
