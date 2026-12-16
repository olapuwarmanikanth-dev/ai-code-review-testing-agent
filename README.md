# AI Software Testing and Code Review Agent

A developer tool that inspects a Git repository or a patch, runs deterministic checks (linters, type checks, security lint, the test suite) in a sandbox, adds clearly labelled AI review suggestions, and writes a report. It **never changes, commits, pushes, approves or merges code**.

**Status: design phase (Phase 1).** Nothing is implemented yet. Design documents:

- [Architecture](docs/architecture.md)
- [Finding model](docs/finding-model.md)
- [Data model](docs/data-model.md)
- [CLI and API contract](docs/api.md)
- [Security and threat model](docs/security.md)
- [Implementation plan](docs/implementation-plan.md)
- [Requirements traceability](docs/requirements-traceability.md)

License: MIT.
