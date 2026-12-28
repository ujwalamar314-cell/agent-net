# AgentNet Progress

## Step Checklist

- [x] Step 0: Project setup
- [x] Step 1: Cryptographic identity
- [x] Step 2: Database and audit log
- [x] Step 3: Owners, registry, profiles
- [x] Step 4: Signed requests (**M1**)
- [ ] Step 5: Permissions and human control
- [ ] Step 6: Discovery
- [ ] Step 7: The task and its verifiers
- [ ] Step 8: Contracts
- [ ] Step 9: The three agents
- [ ] Step 10: Demo (**M2**)
- [ ] Step 11: Reputation
- [ ] Step 12: Peer reviews (**M3**)
- [ ] Step 13: Attack 1, impersonation
- [ ] Step 14: Attack 2, fake reviews
- [ ] Step 15: Attack 3, bad work
- [ ] Step 16: Bonus, mystery shopper probes (**M4**)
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

## Decisions

- Using `.venv` in the project root (gitignored) for isolated dependency management on Python 3.14.

## Blocked

_None._

## Known Limitations

- **Audit log truncation:** Cutting entries off the end of the `audit` table is only detectable if the latest `entry_hash` is kept elsewhere.
