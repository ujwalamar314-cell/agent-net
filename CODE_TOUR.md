# AgentNet Code Tour

## File Map (2 lines each)

- `run.py`: Unified CLI entry point (`check`, `demo`, `attack`, `serve`, `verify-log`). Starts ephemeral or persistent hubs as needed.
- `agentnet/crypto.py`: Ed25519 keypair generation, canonical JSON serialization, signing/verification, and `agt_` ID derivation.
- `agentnet/hub/db.py`: SQLite schema (`owners`, `agents`, `contracts`, `submissions`, `reviews`, `reputation_events`, `nonces`, `audit`, `system_state`) and `Database.write_tx()` using `RLock` + `BEGIN IMMEDIATE`.
- `agentnet/hub/audit.py`: Append-only SHA-256 hash-chained audit logger (`append_audit`) and full-chain integrity checker (`verify_audit_log`).
- `agentnet/hub/registry.py`: Owner & dual-signature agent registration, NFKC/lookalike name normalization, and profile builder with reputation events.
- `agentnet/hub/auth.py`: FastAPI dependency `authenticate_agent_request` verifying `X-Agent-Id`, `X-Timestamp` (±60 s), `X-Nonce`, and `X-Signature`.
- `agentnet/hub/control.py`: `require_active_and_permission` dependency and admin controls (`suspend_agent`, `resume_agent`, `cancel_contract`, `set_global_stop`).
- `agentnet/hub/discovery.py`: Eligible-agent filtering and deterministic ranking (`reputation + 10/sqrt(1 + completed_jobs)`), with audit logging of candidates.
- `agentnet/hub/reputation.py`: Append-only score calculation `100*a/(a+b)`, `0.7^k` pair decay, `0.5x` sibling whitewashing guard, and 3-failure auto-quarantine.
- `agentnet/hub/contracts.py`: Contract state machine (`OFFERED -> ACCEPTED -> SUBMITTED -> VERIFIED/FAILED`, `CANCELLED`, `EXPIRED`), max 3 attempts, and verification on submit.
- `agentnet/hub/reviews.py`: Signed peer-review validation (verified distinct owners, `review` permission, no positive review on `FAILED`, HTML-escaped comments).
- `agentnet/hub/probes.py`: Mystery-shopper probe dispatcher creating indistinguishable test contracts with `0.25` pass weight and full `3.0` failure weight.
- `agentnet/hub/app.py`: FastAPI application factory (`create_app`) wiring all routes, size/rate-limit middleware, and the dashboard UI.
- `agentnet/tasks/generator.py`: Deterministic seeded sales CSV generator with deliberate formatting/value/duplicate errors.
- `agentnet/tasks/rules.py`: Written specification and pure Python implementation of `clean_sales_csv` and `analyze_cleaned_rows`.
- `agentnet/tasks/verifiers.py`: Strict hub-side verifiers (`verify_clean`, `verify_analyze`, `verify_report`) checking schema, values, payload size, and grounded prose numbers.
- `agentnet/agents/sdk.py`: `AgentClient` HTTP wrapper that auto-signs requests and `run_worker_loop` polling helper.
- `agentnet/agents/cleaner.py`: Lead agent process that cleans CSVs and autonomously discovers/delegates to Analyst and Reporter.
- `agentnet/agents/analyst.py`: Worker agent process that computes regional/product revenue analysis.
- `agentnet/agents/reporter.py`: Worker agent process that formats verified analysis facts into a grounded summary.
- `agentnet/ui/index.html`: Single-page polling dashboard rendering all untrusted text via `textContent`.
- `agentnet/demo.py`: Repeatable 3-agent E2E demo runner on an ephemeral localhost hub.
- `attacks/common.py`, `impersonation.py`, `fake_reviews.py`, `bad_work.py`: Live HTTP attack suites exercising the running hub.

## Flow of One Signed Request (`POST /contracts/{id}/submit`)

1. `AgentClient.post()` in `agentnet/agents/sdk.py` hashes the JSON body, constructs `METHOD\nPATH\nQUERY\nBODY_SHA256\nTS\nNONCE`, signs with Ed25519, and sends `X-Agent-Id`, `X-Timestamp`, `X-Nonce`, `X-Signature`.
2. `enforce_limits` middleware in `agentnet/hub/app.py` checks the 128 KB body size cap.
3. `require_active_and_permission()` in `agentnet/hub/control.py` runs `authenticate_agent_request()` (`agentnet/hub/auth.py`) to verify signature, ±60 s timestamp, and single-use nonce, then checks `global_stop` and `agent.status == 'active'`.
4. `contracts.submit_contract()` (`agentnet/hub/contracts.py`) runs inside `db.write_tx()`, verifies assignment, `ACCEPTED` state, deadline, and `work:{task_type}` permission, then calls `verify_task()` (`agentnet/tasks/verifiers.py`).
5. Hub updates contract to `VERIFIED`/`FAILED`, records `submissions`, calls `record_contract_outcome()` (`agentnet/hub/reputation.py`), appends to `audit` (`agentnet/hub/audit.py`), and returns the result.

## Five Likely Live Changes (and Where to Make Them)

1. **Add a new task type (e.g. `summarize`):** Add permission `work:summarize` + capability mapping in `agentnet/hub/registry.py` (`VALID_PERMISSIONS`, `CAPABILITY_TO_PERMISSION`), add `verify_summarize` in `agentnet/tasks/verifiers.py` (`verify_task`), and add a worker module in `agentnet/agents/`.
2. **Change reputation weights or quarantine threshold:** Edit `PRIOR_A`, `PRIOR_B`, `PAIR_DECAY`, `FAILURE_WEIGHT`, or `QUARANTINE_THRESHOLD` at the top of `agentnet/hub/reputation.py`.
3. **Adjust discovery newcomer boost:** Edit the `rank_score = rep + 10.0 / math.sqrt(1.0 + completed)` formula in `discover_candidates()` in `agentnet/hub/discovery.py`.
4. **Change request clock-skew or nonce window:** Edit `MAX_CLOCK_SKEW_SECONDS` (60 s) or nonce pruning window (300 s) in `agentnet/hub/auth.py`.
5. **Change peer review weight or comment length:** Edit `REVIEW_BASE_WEIGHT` (0.25) or `MAX_COMMENT_CHARS` (280) in `agentnet/hub/reviews.py`.
