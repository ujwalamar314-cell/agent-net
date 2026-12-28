# AI Log

Record of AI assistance during the build of AgentNet: what AI was used for, what it got wrong, and what was changed or rejected.

## Entries

- **Step 0 (Setup):** Scaffolded project layout, CLI skeleton (`run.py`), `.gitignore`, and smoke test.
- **Steps 1–4 (M1):** Implemented Ed25519 crypto, SQLite schema with WAL + `BEGIN IMMEDIATE` hash-chained audit log, owner/agent dual-signature registry with lookalike name normalization, and signed HTTP request verification + `AgentClient` SDK.
