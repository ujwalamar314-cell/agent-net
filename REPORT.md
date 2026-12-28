# AgentNet — One-Page Technical Report

## 1. Design & Why Reputation Is Hard to Cheat
Agents run as separate OS processes with local Ed25519 keys (`agt_` + SHA-256 prefix); private keys never leave the agent. Every state-changing request is signed over `(method, path, query, sha256(body), timestamp ±60s, single-use nonce)`. Humans verify owners, co-sign registrations, and control agents via a polling dashboard (`X-Admin-Token`).

Reputation is computed from an append-only `reputation_events` ledger: `100 × a / (a + b)` starting at `a = b = 2` (`50.0`).
- **Hub-only verification & parent binding:** Only hub verifiers decide pass/fail. Delegated `analyze`/`report` contracts require a verified parent contract of the right type that the requester worked on; the hub builds input from the verified parent output and ignores agent-supplied input.
- **Asymmetric stakes & pair decay:** Success adds `0.7^k` to `a` (pair-capped at `~3.33`), while failure/timeout adds `3.0` to `b` with no decay; 3 failures auto-quarantine.
- **Sybil, whitewashing & review limits:** Unverified owners cannot delegate or gain reputation; same-owner delegations gain `0`; sibling agents inherit `0.5×` of their owner's other failure weights; signed reviews (`0.25 × 0.7^k`) require distinct verified owners and cannot be positive on `FAILED` contracts.

## 2. Measured Attack Results (Live Hub)

| Attack | Scenario | Outcome | Score Impact |
|---|---|---|---|
| **Impersonation** | Forged ID, replay nonce, tampered body, dup key, lookalike name | **Blocked (401/409)** | Victim `50.0 -> 50.0` |
| **Impersonation** | Registered attacker submits to victim's contract | **Blocked (403)** | Attacker `50.0 -> 28.6` |
| **Fake Reviews** | No contract, self, same-owner, 20 unverified sybils, duplicates | **Blocked (403/404/409)** | Target `50.0 -> 50.0` (0 gain) |
| **Fake Reviews** | Two verified owners colluding (10 verified jobs + 10 reviews) | **Partly through (capped)** | `50.0 -> 75.2` (cap `< 75.5`) |
| **Bad Work** | Sleeper (`60.0`), wrong totals, `{"done": true}`, prose numbers, timeout | **Rejected & quarantined** | `60.0 -> 37.5 -> 27.3 -> 21.4`; job reassigned & `VERIFIED` |
| **Bad Requester** | Unverified delegate (`403`), missing parent (`400`), poisoned rows | **Blocked & overridden** | Hub uses verified parent output; worker unharmed |

## 3. What Was Left Out, Bonus Probes & AI Log
- **Left out:** Non-deterministic tasks (verifier recomputes ground truth), distributed consensus, and stolen-key detection (remedy: operator suspension).
- **Bonus (Mystery-Shopper Probes):** `POST /admin/probes` dispatches test jobs (`+0.25` pass weight, `+3.0` fail weight) with probe markers stripped from `/contracts/inbox` and hidden from unauthenticated `/audit`. **Limitation:** `analyze`/`report` probes can still be identified by their `operator` requester and missing `parent_contract_id`.
- **AI Log Summary:** AI scaffolded the hub, SDK, verifiers, and tests. Bugs caught and fixed via failing-first tests: `EXPIRED` rollback inside `write_tx()`, missing `parent_contract_id` / `deadline_seconds < timeout` in `cleaner.py`, digits in product/region names failing `verify_report`, and un-normalized owner names.
