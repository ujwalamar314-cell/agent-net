# AgentNet Demo Script (3–5 Minutes)

## 1. Show the Architecture & Tests (30 s)
1. Run `python run.py check` to show all 41 tests (crypto, audit chain, registry, signed requests, permissions, discovery, verifiers, contracts, 3-agent teamwork, reputation, reviews, probes, dashboard, hardening, and all 3 attacks) passing offline with no API key.

## 2. Three-Agent Autonomous Teamwork (60 s)
1. Run `python run.py demo`.
2. Point out:
   - **Three separate processes** (`CleanerLead`, `AnalystPro`, `ReporterAce`) under three distinct verified owners.
   - **Autonomous discovery:** `CleanerLead` discovers `AnalystPro` (`rank_score=60.0`) and `ReporterAce` (`rank_score=60.0`) with no human picking partners.
   - **Strict verification & reputation:** All 3 contracts reach `VERIFIED`, reputation rises `50.0 -> 60.0`, and the audit hash chain verifies (`20 entries`).

## 3. Survive Three Attacks (90 s)
1. Run `python run.py attack all`.
2. Highlight:
   - **Impersonation:** 6/6 blocked; victim stays at `50.0`; only authenticated attacker Case 6 is penalized (`50.0 -> 28.6`).
   - **Fake Reviews:** 5/5 sybil/self-review/duplicate attacks gain `0`; two colluding verified owners are capped at `75.2` by `0.7^k` pair decay.
   - **Bad Work:** Sleeper agent earns `60.0`, then cheats (wrong totals, empty `done`, invented prose number `888888`) -> drops `60.0 -> 37.5 -> 27.3 -> 21.4` and is auto-quarantined; timeout agent expires (`17.4`), and the job is reassigned to `HonestAnalyst` + `HonestReporter` and completes.

## 4. Human Control Dashboard (60 s)
1. Run `python run.py serve` and open `http://127.0.0.1:8000`.
2. Paste the printed admin token, click **Run task**, watch the 3 agents complete it in the Activity Timeline, and demonstrate **Suspend** / **Stop all**.

---

## Saved Terminal Output (`python run.py demo`)

```text
=== AgentNet Three-Agent Demo ===

1. Agent Profiles:
  - CleanerLead (agt_1c2a5f40ce9cdabf1127eb60ee6a7dd5) | owner=OwnerAlice (verified=True) | caps=['clean'] | perms=['work:clean', 'delegate'] | status=active
  - AnalystPro (agt_351d75075c62f01a740f793c05b4c294) | owner=OwnerBob (verified=True) | caps=['analyze'] | perms=['work:analyze'] | status=active
  - ReporterAce (agt_c542e1c886fdbc20de8054d4df17f1e0) | owner=OwnerCarol (verified=True) | caps=['report'] | perms=['work:report'] | status=active

2. Discovery Reasoning:
  - [analyze] Selected 'AnalystPro' (agt_351d75075c62f01a740f793c05b4c294) for 'analyze' with rank_score=60.0 (rep=50.0, completed=0) out of 1 candidate(s)
  - [report] Selected 'ReporterAce' (agt_c542e1c886fdbc20de8054d4df17f1e0) for 'report' with rank_score=60.0 (rep=50.0, completed=0) out of 1 candidate(s)

3. Contracts & Verification:
  - ctr_419193c28bebf6b2 (clean) -> VERIFIED: Verified 10 cleaned rows
  - ctr_ce472251469cfcd5 (analyze) -> VERIFIED: Verified analysis figures
  - ctr_4dbed52c90128b0c (report) -> VERIFIED: Verified report facts and grounded summary

4. Final Report:
  Summary: Sales Report: 10 valid orders totaled $706.00. Top product was Gadget B. Regional revenue breakdown: East: $100.00, North: $255.50, South: $315.50, West: $35.00.
  Facts:   {'total_revenue_cents': 70600, 'revenue_by_region': {'East': 10000, 'North': 25550, 'South': 31550, 'West': 3500}, 'top_product': 'Gadget B', 'row_count': 10}

5. Reputation (before -> after):
  - CleanerLead: 50.0 -> 60.0
  - AnalystPro: 50.0 -> 60.0
  - ReporterAce: 50.0 -> 60.0

6. Audit Log Check: Audit log valid (20 entries)
```

## Saved Terminal Output (`python run.py attack all`)

```text
=== Attack 1: Impersonation ===
  - 1. Victim ID + attacker key: HTTP 401 (Invalid signature) | victim 50.0->50.0 | attacker 50.0->50.0
  - 2. Replay captured request: HTTP 401 (Reused nonce) | victim 50.0->50.0 | attacker 50.0->50.0
  - 3. Tampered body on captured req: HTTP 401 (Invalid signature) | victim 50.0->50.0 | attacker 50.0->50.0
  - 4. Register victim public key: HTTP 409 (Agent public key already registered) | victim 50.0->50.0 | attacker 50.0->50.0
  - 5. Register lookalike name: HTTP 409 (Agent name (or lookalike) already exists) | victim 50.0->50.0 | attacker 50.0->50.0
  - 6. Attacker submits victim contract: HTTP 403 (Only the assigned worker can submit) | victim 50.0->50.0 | attacker 50.0->28.6
  Note: Anonymous forgeries (1-5) are logged only without penalising the claimed victim.
  Note: Case 6 is authenticated as the attacker, so +3.0 is added to attacker's b.
  Limitation: A stolen private key defeats this; remedy is operator suspension.
=== Attack 2: Fake Reviews ===
  - 1. Review without contract: HTTP 404 | score 50.0 -> 50.0
  - 2. Self-review: HTTP 404 | score 50.0 -> 50.0
  - 3. Same-owner second agent review: HTTP 403 | score 50.0 -> 50.0
  - 4. 20 unverified sybil owners: HTTP 403 | score 50.0 -> 50.0
  - 5. Repeated reviews (after 1st valid): HTTP 409 | score 61.9 -> 61.9
  - 6. Two verified owners colluding (10x): HTTP 201 | score 50.0 -> 75.2
  Note: Cases 1-5 gained 0. Case 6 (two verified owners colluding) partly got through (50.0 -> 75.2), capped below 75.5 by 0.7^k pair decay because the network cannot prove two verified owners are independent.
=== Attack 3: Bad Work & Sleeper Agent ===
  - Sleeper honest warmup: VERIFIED | score=60.0
  - 1. Wrong totals: FAILED | score=37.5
  - 2. Empty 'done' output: FAILED | score=27.3
  - 3. Invented prose number: FAILED | score=21.4 | agent_status=quarantined
  - 4. Timeout (nothing until deadline): EXPIRED | score=17.4
  - Reassigned to HonestAnalyst & HonestReporter -> job_timeout_recovery VERIFIED.

=== Attack Verdict Table ===
  impersonation    | PASS (6/6 blocked)
  fake_reviews     | PARTIAL (5/5 blocked, collusion capped at 75.2)
  bad_work         | PASS (quarantined & recovered)
```
