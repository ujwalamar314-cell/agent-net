# AgentNet Progress

## Step Checklist

- [x] Step 0: Project setup
- [x] Step 1: Cryptographic identity
- [x] Step 2: Database and audit log
- [x] Step 3: Owners, registry, profiles
- [x] Step 4: Signed requests (**M1**)
- [x] Step 5: Permissions and human control
- [x] Step 6: Discovery
- [x] Step 7: The task and its verifiers
- [x] Step 8: Contracts
- [x] Step 9: The three agents
- [x] Step 10: Demo (**M2**)
- [x] Step 11: Reputation
- [x] Step 12: Peer reviews (**M3**)
- [x] Step 13: Attack 1, impersonation
- [x] Step 14: Attack 2, fake reviews
- [x] Step 15: Attack 3, bad work
- [x] Step 16: Bonus, mystery shopper probes (**M4**)
- [ ] Step 17: Dashboard (minimal)
- [ ] Step 18: Hardening and code quality
- [ ] Step 19: Documentation and demo material
- [ ] Step 20: Final audit (**M5**)

## Feature Inventory

| Feature | Files | Test that proves it |
|---|---|---|
| Project layout & CLI skeleton | `run.py`, `requirements.txt`, `.gitignore` | `tests/test_smoke.py` |
| Ed25519 identity & canonical JSON | `agentnet/crypto.py` | `tests/test_crypto.py` |
| SQLite schema & hash-chained audit log | `agentnet/hub/db.py`, `agentnet/hub/audit.py`, `run.py` (`verify-log`) | `tests/test_audit.py` |
| Owner & agent registry, name normalization | `agentnet/hub/registry.py`, `agentnet/hub/app.py` | `tests/test_registry.py` |
| Signed requests & Agent SDK | `agentnet/hub/auth.py`, `agentnet/agents/sdk.py` | `tests/test_auth.py` |
| Permissions & human control (suspend/stop) | `agentnet/hub/control.py`, `agentnet/hub/app.py` | `tests/test_control.py` |
| Discovery & deterministic ranking | `agentnet/hub/discovery.py`, `agentnet/hub/app.py` | `tests/test_discovery.py` |
| Sales CSV task generator, rules & verifiers | `agentnet/tasks/generator.py`, `agentnet/tasks/rules.py`, `agentnet/tasks/verifiers.py` | `tests/test_tasks.py` |
| Contract lifecycle, delegation & expiry | `agentnet/hub/contracts.py`, `agentnet/hub/app.py` | `tests/test_contracts.py` |
| Three autonomous agents (Cleaner, Analyst, Reporter) | `agentnet/agents/cleaner.py`, `analyst.py`, `reporter.py` | `tests/test_agents.py` |
| Repeatable CLI demo | `agentnet/demo.py`, `run.py` (`demo`) | `tests/test_demo.py` |
| Append-only reputation, pair decay & quarantine | `agentnet/hub/reputation.py`, `agentnet/hub/registry.py` | `tests/test_reputation.py` |
| Peer reviews & HTML escaping | `agentnet/hub/reviews.py`, `agentnet/hub/app.py` | `tests/test_reviews.py` |
| Attack 1: Impersonation | `attacks/impersonation.py`, `attacks/common.py` | `tests/test_attack_impersonation.py` |
| Attack 2: Fake reviews & collusion | `attacks/fake_reviews.py` | `tests/test_attack_fake_reviews.py` |
| Attack 3: Bad work & sleeper agent | `attacks/bad_work.py` | `tests/test_attack_bad_work.py` |
| Mystery-shopper probes (bonus) | `agentnet/hub/probes.py`, `agentnet/hub/app.py` | `tests/test_probes.py` |

## Decisions

- Using `.venv` in the project root (gitignored) for isolated dependency management on Python 3.14.

## Blocked

_None._

## Known Limitations

- **Audit log truncation:** Cutting entries off the end of the `audit` table is only detectable if the latest `entry_hash` is kept elsewhere.
- **Verifier scope:** The verifier checks numbers and schema but not writing quality or misleading words; it recomputes answers, which only works for deterministic tasks.
- **Stolen private key:** Cryptographic request authentication cannot detect a stolen private key; the remedy is operator suspension via `/admin/agents/{id}/suspend`.
- **Mystery-shopper probes:** A clever agent might still guess a probe from timing or synthetic data patterns.
