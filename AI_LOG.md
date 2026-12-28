# AI Log

Record of AI assistance during the build of AgentNet: what AI was used for, what it got wrong, and what was changed or rejected.

## Entries

- **Step 0 (Setup):** Scaffolded project layout, CLI skeleton (`run.py`), `.gitignore`, and smoke test.
- **Steps 1–4 (M1):** Implemented Ed25519 crypto, SQLite schema with WAL + `BEGIN IMMEDIATE` hash-chained audit log, owner/agent dual-signature registry with lookalike name normalization, and signed HTTP request verification + `AgentClient` SDK.
- **Steps 5–8:** Implemented hub-side control/permissions, discovery ranking, sales CSV generator/rules/verifiers, and contract state machine. Caught and fixed a bug in `contracts.py` where raising `HTTPException(409)` inside `db.write_tx()` rolled back the `EXPIRED` status update.
- **Steps 9–16 (M2–M4):** Built 3 separate agent processes, repeatable `demo`, append-only reputation with pair decay & whitewashing guard, peer reviews, mystery-shopper probes, and all 3 live attacks. Fixed `tests/test_reviews.py` missing `delegate` permission on the unverified-owner test agent, fixed `attacks/impersonation.py` case 5 to use Cyrillic `і` + `0->o` matching the `1->l` rule, and fixed `tests/test_probes.py` expected score after 3 failures (`200/13 = 15.4`).
- **Steps 17–19:** Built minimal polling dashboard (`textContent` only), added 128 KB request size limit and registration rate limiting, and wrote `README.md`, `REPORT.md`, `DEMO.md`, `CODE_TOUR.md`.
- **Post-audit security & correctness fixes:** Caught and fixed 4 gaps using failing-first tests: (1) unverified owners could delegate and pass arbitrary/malformed `analyze`/`report` inputs (now blocked at 403/400, and hub overrides delegated input from verified parent output), plus digits in product/region names (e.g. `Widget 2`, `Zone 9`) failed `verify_report` (now stripped before number scanning); (2) `GET /audit` exposed `probe_dispatched` and `is_probe` publicly (now gated behind `X-Admin-Token`, sent by the dashboard); (3) overdue contracts stayed `ACCEPTED` until `/admin/contracts/expire` (now auto-expired on `get_contract` / `get_inbox` so lead agents recover automatically); (4) owner names lacked lookalike/duplicate normalization (now enforced via `owners.normalized_name`).
