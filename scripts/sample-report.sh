#!/usr/bin/env bash
# Regenerates docs/sample-report.md (full scan) and docs/sample-report-patch.md (patch review) from
# the seeded sample repository. AI review uses the scripted mock provider: no model is called.
#   bash scripts/sample-report.sh                       # Docker sandbox when available
#   ALLOW_UNSANDBOXED=1 bash scripts/sample-report.sh   # no Docker: run the sample's tests locally
set -euo pipefail
cd "$(dirname "$0")/.."
REVAGENT=${REVAGENT:-revagent}
work=$(mktemp -d)
if command -v cygpath >/dev/null 2>&1; then work=$(cygpath -m "$work"); fi  # Git Bash on Windows
trap 'rm -rf "$work"' EXIT
export REVAGENT_DB_URL="sqlite:///$work/sample.db"
export MOCK_AI_SCRIPT=sample_repos/shopcart.mock-ai.json
extra=()
if [[ -n "${ALLOW_UNSANDBOXED:-}" ]]; then extra+=(--allow-unsandboxed); fi

"$REVAGENT" scan --repo sample_repos/shopcart --ai mock --tools ruff,bandit,pytest \
  --format md,sarif --out "$work/full" "${extra[@]}"
"$REVAGENT" scan --repo sample_repos/shopcart --patch sample_repos/shopcart-gift-card.patch --ai off \
  --tools ruff,bandit,pytest --format md --out "$work/patch" "${extra[@]}"

cp "$work/full/scan-1.md" docs/sample-report.md
cp "$work/full/scan-1.sarif" docs/sample-report.sarif
cp "$work/patch/scan-2.md" docs/sample-report-patch.md
echo "wrote docs/sample-report.md, docs/sample-report.sarif, docs/sample-report-patch.md"
