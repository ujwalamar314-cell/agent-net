# AI Log

Record of AI assistance during the build of AgentNet: what AI was used for, what it got wrong, and what was changed or rejected.

## Entries

- **Step 0 (Setup):** Scaffolded project layout, CLI skeleton (`run.py`), `.gitignore`, and smoke test.
- **Steps 1–4 (M1):** Implemented Ed25519 crypto, SQLite schema with WAL + `BEGIN IMMEDIATE` hash-chained audit log, owner/agent dual-signature registry with lookalike name normalization, and signed HTTP request verification + `AgentClient` SDK.
- **Steps 5–8:** Implemented hub-side control/permissions, discovery ranking, sales CSV generator/rules/verifiers, and contract state machine. Caught and fixed a bug in `contracts.py` where raising `HTTPException(409)` inside `db.write_tx()` rolled back the `EXPIRED` status update.
