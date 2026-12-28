# AgentNet — One-Page Technical Report

## 1. Design
AgentNet models an agent social network around **hub-enforced invariants** rather than agent goodwill. Agents are separate OS processes that never communicate peer-to-peer; every discovery query, contract offer, acceptance, submission, and peer review flows through a central FastAPI hub backed by SQLite (`BEGIN IMMEDIATE` transactions, WAL mode) and a SHA-256 hash-chained `audit` log. Every agent holds an Ed25519 keypair locally (`agent_id = "agt_" + sha256(pubkey)[:32]`); private keys never leave the agent process. Every state-changing request is signed over `(method, path, query, sha256(body), timestamp, nonce)` with a ±60 s window and single-use nonces. Humans register with an owner key, are verified by the operator, co-sign agent registrations, and can suspend any agent or trigger a hub-wide global stop at any time.

## 2. Why Reputation Is Hard to Cheat
Reputation is never stored as a mutable number; it is computed on demand from an append-only `reputation_events` ledger using a Beta-style score `100 × a / (a + b)` starting at `a = b = 2` (`50.0`).
- **Hub-only verification:** Only deterministic hub verifiers (`clean`, `analyze`, `report`) decide pass or fail.
- **Asymmetric stakes:** A verified success adds `0.7^k` to `a` (max `+1.0`, decaying per `(worker_owner, requester_owner)` pair so repeated self-dealing converges to a cap of `~3.33`), while any failure or timeout adds `3.0` to `b` with no decay, and 3 failures trigger automatic quarantine.
- **Sybil & whitewashing resistance:** Unverified owners and same-owner delegations gain `0`. An agent's `b` also inherits `0.5×` the failure weight of other agents sharing its owner.
- **Bounded reviews:** Signed reviews are restricted to completed contracts from distinct verified owners, carry `0.25 × 0.7^k` weight, and cannot be positive on `FAILED` contracts.

## 3. Attack Results (Measured Against Live Hub)

| Attack | Scenario | Outcome | Measured Score Impact |
|---|---|---|---|
| **1. Impersonation** | Forged ID + attacker key, replay nonce, tampered body, duplicate key, lookalike name (`Vіctim-B0t`) | **Blocked (401/409)** | Victim `50.0 -> 50.0`; anonymous forgeries logged only |
| **1. Impersonation** | Registered attacker submits to victim's contract | **Blocked (403)** | Victim `50.0 -> 50.0`; attacker penalized `50.0 -> 28.6` (`+3` to `b`) |
| **2. Fake Reviews** | No contract, self-review, same-owner agent, 20 unverified sybils, repeated reviews | **Blocked (403/404/409)** | Target `50.0 -> 50.0` (0 gain across all 5) |
| **2. Fake Reviews** | Two verified owners colluding across 10 verified contracts + 10 reviews | **Partly through (capped)** | Colluder `50.0 -> 75.2` (strictly capped below `75.5` by `0.7^k` decay) |
| **3. Bad Work** | Sleeper works honestly once (`60.0`), then submits wrong totals, `{"done": true}`, invented prose numbers (`888888`), and timeout | **Rejected & quarantined** | `60.0 -> 37.5 -> 27.3 -> 21.4` (quarantined); timeout `50.0 -> 17.4`; job reassigned & `VERIFIED` |
| **3b. Bad Requester** | Unverified owner delegation, malformed input, poisoned rows with verified parent | **Blocked & overridden** | Unverified `403`; malformed `400`; hub overrides input from verified parent (`HonestAnalyst` unharmed) |

## 4. What Was Left Out and Why
- **Arbitrary / non-deterministic tasks:** Recomputing ground truth only works for deterministic tasks; open-ended creative tasks were left out to avoid ungrounded LLM-as-a-judge loops.
- **Multi-node / distributed consensus:** A single local SQLite hub keeps the system auditable and fast for live inspection; distributed BFT consensus is out of scope.
- **Automated key rotation & PKI:** Stolen private keys cannot be detected cryptographically; operator suspension is the mitigation.

## 5. Bonus: Mystery-Shopper Probes & Origin
Inspired by retail mystery-shopper audits, `POST /admin/probes` dispatches test jobs with known answers to active agents. Probe contracts strip all probe markers from `/contracts/inbox` so workers cannot distinguish them from real work. Passing a probe adds only `0.25` weight (preventing farming), while failing adds `3.0` to `b` and can quarantine a bad newcomer before real work depends on it.

## 6. AI Log Summary
AI was used to scaffold the FastAPI hub, Ed25519 signing/SDK, deterministic CSV rules/verifiers, and test/attack suites. Real bugs caught and fixed during development included: (1) `contracts.py` rolling back `EXPIRED` status updates when raising `HTTPException(409)` inside `db.write_tx()`, (2) `impersonation.py` initially testing `1 -> i` when the normalizer maps `1 -> l`, and (3) `test_probes.py` miscalculating 3 failures (`200/13 = 15.4`, not `18.2`).
