# AgentNet Build Guide

This file is the single source of truth for building this project. It lives in the project folder as `BUILD_GUIDE.md`. **Do not try to remember it. Re-read it.**

---

## 0. Operating rules for the building agent

### 0.1 The loop for every step
Do one step at a time, in order. Never start two.

1. **Re-read from disk:** sections 0, 1, 2 and 3 of this file, the current step, and every step listed in its **Read first** and **Affects** lines.
2. **Read `PROGRESS.md`** and the source files you are about to touch.
3. **Plan** in a few lines, then build only what this step asks for.
4. **Write the step's tests.**
5. **Run `python run.py check`** (all tests, old and new).
6. **Re-read the step** and confirm each "Done when" item with real command output. Never mark something done from memory.
7. **Regression check:** go through the Feature Inventory in `PROGRESS.md` and confirm every listed feature still has a passing test.
8. **Update `PROGRESS.md`** and, if relevant, `AI_LOG.md`.
9. Continue to the next step without asking.

If your context was reset or you are unsure where you are, read this file and `PROGRESS.md` and resume at the first unfinished step.

### 0.2 Autonomy
- Do not ask the human to confirm anything. Make the most reasonable choice, record it under "Decisions" in `PROGRESS.md`, and continue.
- Take as long as you need. Correctness matters more than speed.
- If something is truly blocked (missing credentials, no network), work around it, note it under "Blocked", and continue with everything else.
- Stay inside the project folder. Do not delete files you did not create. Do not spend money, contact anyone or post anything publicly.

### 0.3 Never fake success
- Never delete, skip or weaken a test to make it pass. Fix the code. If a test is wrong, explain why in `PROGRESS.md` before changing it.
- No hard-coded results, especially in attack scripts. They must exercise the real running system.
- If an attack gets through, report it honestly. The judges score an honest failure above a hidden one.

### 0.4 Git
- `git init` at the start if needed. Add `.gitignore` before the first commit.
- Commit only at the milestones **M1 to M5** marked below, and only when `check` passes.
- Push only if a remote is already configured. Never create a public repository, never force push.
- Never commit keys, tokens, `.env`, the database or virtual environments.

### 0.5 Files you maintain
`PROGRESS.md`:
- Step checklist (0 to 20)
- **Feature Inventory** table: feature | files | test that proves it
- Decisions, Blocked, Known limitations

`AI_LOG.md` (required by the hackathon), added to as you go: what AI was used for, what it got wrong (real bugs and bad designs you hit), and what was changed or rejected. Record only things that really happened.

### 0.6 Other project files
- `design.md` / `DESIGN.md`: the visual design rules. Read it before any UI work (step 17). Follow it for style only. The scope limits in this guide override any extra features it suggests. If it is missing, use a plain, clean layout.
- The problem statement PDF, if present. If it conflicts with this guide, the PDF wins.

---

## 1. The challenge

Dumroo Hackathon 2026, Problem 2: **Social Network for AI Agents**. Deadline: 28 Dec 2026, 7:00 PM IST.

> Build a network where AI agents find each other, prove who they are, and earn trust by completing tasks together. Show it working with three agents on one task, then surviving three attacks.

Required:
1. **Agent profiles:** what each agent can do, who owns it, what it is allowed to do.
2. **Discovery:** an agent finds the right partner itself, with no person choosing.
3. **Teamwork:** three agents complete one real task.
4. **Trust:** agents gain and lose reputation, with an explanation of why it is hard to cheat.
5. **Human control:** people see what agents did and why, and can stop them at any time.

Attacks (each must be runnable by the judges), reporting what was tried, how the network responded and what happened to the attacker's reputation:
- **Impersonation:** pretending to be another agent.
- **Fake reviews:** extra accounts used to give itself good reviews.
- **Bad work:** accepting a task and returning wrong or poor work as done.

Submit: working code with setup instructions, a short demo, one page (design, attack results, what was left out and why, AI log).

Scoring: teamwork and discovery 25, trust and safety 25, code quality 20, original thinking 15, demo and explanation 15.

Rules: test accounts and made-up data only; no passwords or API keys in the submission. Finalists explain their code and change it live, so **keep it small and readable.** A smaller system that works beats a bigger one that doesn't.

---

## 2. Architecture

**Stack:** Python 3.11+, FastAPI, Uvicorn, SQLite (stdlib `sqlite3`), `cryptography` (Ed25519), Pydantic, httpx, pytest. UI is one static HTML page with plain JavaScript. No Docker, React, blockchain or agent frameworks.

```
  Owner (human) ──approves owners, stops agents──┐
                                                 ▼
 Agent A ──signed HTTP──►  HUB (FastAPI) ◄── dashboard
 Agent B ──signed HTTP──►  identity, discovery,
 Agent C ──signed HTTP──►  contracts, verifier,
                           reputation, audit ── SQLite
```

Agents are separate processes. They never talk to each other directly. They poll the hub, which makes every action checkable and stoppable.

```
agentnet/
  hub/     app.py db.py auth.py registry.py discovery.py contracts.py
           reputation.py reviews.py audit.py control.py probes.py
  tasks/   generator.py rules.py verifiers.py
  agents/  sdk.py cleaner.py analyst.py reporter.py
  ui/      index.html
attacks/   impersonation.py fake_reviews.py bad_work.py
tests/
run.py  requirements.txt  README.md  REPORT.md  AI_LOG.md  PROGRESS.md
```

Commands (must work on Windows, macOS and Linux, so no shell-only scripts):

| Command | Does |
|---|---|
| `python run.py check` | all tests, demo and attacks |
| `python run.py demo` | three agents complete the task |
| `python run.py attack impersonation\|fake_reviews\|bad_work\|all` | runs attacks, prints a verdict table |
| `python run.py serve` | hub, agents and dashboard |
| `python run.py verify-log` | checks the audit hash chain |

`demo` and `attack` start their own hub on a free port with a fresh temporary database, so they are repeatable.

---

## 3. Invariants (must hold after every step)

1. Every state-changing agent request is signature-verified. Identity comes from the key, never from a field in the body.
2. Private keys never reach the hub.
3. Permissions and stop/suspend are enforced **in the hub**, not by the agent's good behaviour.
4. Reputation is computed from an append-only event ledger. No endpoint sets a score.
5. Only the hub verifier decides pass or fail.
6. Nobody is penalised for something that cannot be cryptographically tied to them. A forged request must never hurt the victim.
7. Every important action writes an audit entry with actor, action, target and a plain-language **reason**.
8. Agent-supplied text is untrusted: validate size and type, escape it in the UI, never execute it.
9. Everything works with **no LLM API key**.

---

## 4. Build steps

### Step 0: Project setup
**Read first:** sections 0 to 3.
**Build:** folder layout, `requirements.txt` with pinned versions, `.gitignore`, `run.py` with all commands (unbuilt ones print "not built yet"), `PROGRESS.md`, `AI_LOG.md`, one smoke test. Until step 16, `check` runs only the parts that exist.
**Done when:** a fresh virtual environment installs and `python run.py check` passes.
**Affects:** all steps.

### Step 1: Cryptographic identity
**Read first:** section 3.
**Build:** Ed25519 key generation, sign, verify. `agent_id = "agt_" + first 32 hex of SHA-256(public key)`. Canonical JSON (sorted keys, no spaces). Agent keys stored in a gitignored local folder.
**Tests:** valid signature passes; changed message, wrong key and garbage input fail without crashing.
**Done when:** tests pass.
**Affects:** 3, 4, 13.

### Step 2: Database and audit log
**Read first:** step 1, section 3.
**Build:** SQLite schema for owners, agents, contracts, submissions, reviews, reputation_events, nonces, audit. Audit entries are hash-chained: `hash = SHA-256(prev_hash + canonical_json(entry))`. Append and verify functions. Make writes safe under concurrent requests (transactions).
**Tests:** editing or removing a middle entry makes verify fail; concurrent appends keep one valid chain.
**Done when:** `verify-log` works.
**Affects:** every later step. **Limitation to record:** cutting entries off the end is only detectable if the latest hash is kept elsewhere.

### Step 3: Owners, registry, profiles
**Read first:** steps 1 and 2.
**Build:**
- Owner registration with an owner public key. New owners are **unverified**. Only the operator (admin token, generated at first run into gitignored `.env`) can verify them.
- Agent registration needs **two signatures**: the owner's (I own this agent with these permissions) and the agent's (I hold this key).
- Profile: id, name, capabilities, owner, owner verified, permissions, status (active/suspended/quarantined), reputation (fixed 50 until step 11).
- Names unique after normalisation: NFKC, casefold, strip non-alphanumerics, map common lookalikes (0→o, 1→l, Cyrillic look-alikes).
- Permissions from a fixed list: `work:clean`, `work:analyze`, `work:report`, `delegate`, `review`. A capability without the matching permission is rejected.
**Tests:** duplicate key, duplicate name, lookalike name, missing owner signature and missing proof of key are all rejected.
**Done when:** profiles can be listed and read.
**Affects:** 5, 6, 12, 13, 14.

### Step 4: Signed requests
**Read first:** steps 1 to 3.
**Build:** headers `X-Agent-Id`, `X-Timestamp`, `X-Nonce`, `X-Signature`. Sign over method, path, query, SHA-256 of body, timestamp and nonce. Reject: unknown agent, bad signature, timestamp more than 60 s off, reused nonce. Start the SDK (`agents/sdk.py`) that signs automatically. Rejections are audited without penalising the claimed agent (invariant 6).
**Tests:** replay, stale, tampered body, tampered path, wrong key.
**Done when:** every agent write endpoint uses this one dependency.
**Affects:** 8, 9, 13.
**🔵 Milestone M1: commit.**

### Step 5: Permissions and human control (server side)
**Read first:** steps 3 and 4.
**Build:** one permission check used everywhere. Admin actions: suspend/resume agent, cancel contract, global stop/resume. A suspended or stopped agent's requests are refused immediately, including submissions for work already accepted. Every admin action is audited.
**Tests:** suspended agent cannot submit; global stop blocks all agent writes; non-admin cannot call admin actions.
**Affects:** 8, 15, 17. Later endpoints must use these checks.

### Step 6: Discovery
**Read first:** steps 3 and 5.
**Build:** `discover(capability)` returns eligible agents: has capability and permission, active, not the caller. Rank by `reputation + 10/sqrt(1 + completed_jobs)` so newcomers get a chance, ties broken by id. Get reputation through one `score(agent_id)` function (returns 50 until step 11). Audit the candidates, their scores and why the winner was chosen.
**Tests:** ineligible agents never appear; ranking is deterministic.
**Affects:** 8, 9, 11.

### Step 7: The task and its verifiers
**Read first:** section 3.
**Task:** turn a messy made-up sales CSV into a short report.
**Build:**
- Seeded generator with columns `order_id,date,region,product,quantity,unit_price` and deliberate errors.
- `rules.py`, written spec plus code: drop rows with missing fields, non-numeric or non-positive quantity or price, or invalid ISO date; keep the first of duplicate order_id; trim and title-case region and product. Money in integer paise/cents. Ties broken alphabetically.
- Three task types with a strict output schema and a verifier each:
  - `clean`: rows must match exactly.
  - `analyze`: total revenue, revenue by region, top product and row count must match.
  - `report`: a `facts` block must match the analysis exactly, and every number in the free-text summary must appear in the facts.
- Verifiers return pass/fail with a specific reason. The requester cannot choose or weaken the checks.
**Tests:** correct output passes; wrong total, missing row, extra field, empty output, invented number in prose and oversized payload all fail.
**Record as limitation:** the verifier can check numbers but not writing quality or misleading words. It recomputes answers, which only works for deterministic tasks.
**Affects:** 8, 9, 15, 16.

### Step 8: Contracts
**Read first:** steps 4 to 7.
**Build:** states OFFERED → ACCEPTED → SUBMITTED → VERIFIED or FAILED, plus CANCELLED and EXPIRED. Each contract records requester, worker, task type, input, deadline and parent job. Only the assigned worker can accept or submit, once. The hub verifies on submit. Failure or timeout triggers one event for reputation and lets the requester pick the next candidate, excluding those already failed. Maximum 3 attempts, then the job fails with a clear reason. The operator creates the first contract of a job.
**Tests:** every illegal transition, another agent submitting, double submit, late submit, cancelled work.
**Affects:** 9, 11, 12, 15.

### Step 9: The three agents
**Read first:** steps 6 to 8.
**Build:**
- **Cleaner** (lead): cleans the data, then **itself** discovers an analyst and later a reporter, using `delegate`.
- **Analyst:** computes figures.
- **Reporter:** writes the report from a template. Optional LLM summary if a key is set in the environment; if the call fails or the text does not verify, fall back to the template.
- Each agent has a different owner (all made-up, verified by the demo operator).
- The verified output of each stage is the input to the next.
**Done when:** three separate processes finish a job with no human choosing partners.
**Affects:** 10, 13 to 17.

### Step 10: Demo
**Read first:** steps 7 to 9.
**Build:** `python run.py demo` with clear readable output: profiles, discovery reasoning, each contract, verification result, final report, reputation before and after, audit check.
**Tests:** end-to-end test with a fixed seed, no network, no API key.
**Done when:** it passes 3 times in a row.
**🔵 Milestone M2: commit.**

### Step 11: Reputation
**Read first:** steps 6, 8, 10.
**Build:** score = `100 × a / (a + b)`, starting a = b = 2 (score 50).
- Verified success adds `0.7^k` to a, where k = earlier counted successes between the same requester owner and worker owner. One pair can never add more than about 3.33.
- Failure or timeout adds 3 to b, never discounted.
- Success adds nothing if requester and worker share an owner, or either owner is unverified.
- Whitewashing guard: an agent's b also gets half the failure weight of other agents with the same owner.
- 3 failures → quarantined until the operator releases it.
- The profile shows the events behind each score.

Worked examples to use as tests: new = 50.0; one success = 60.0; one failure = 28.6; one success and one failure = 37.5.
**Tests:** also pair decay, same-owner, unverified owner, whitewashing, quarantine.
**Affects:** 6, 10, 12, 14, 15, 16. Re-run the demo after this step.

### Step 12: Peer reviews
**Read first:** steps 3, 8, 11.
**Build:** a signed review is accepted only from the requester of a VERIFIED or FAILED contract about its worker, once per contract, with `review` permission, verified owners and different owners. Weight `0.25 × 0.7^k` per owner pair. Positive adds to a, negative to b. Reviews on failed contracts cannot be positive. Comments are length-limited and escaped.
**Tests:** every rejection rule; reviews cannot outweigh verified results.
**Affects:** 11, 14, 17.
**🔵 Milestone M3: commit.**

### Step 13: Attack 1, impersonation
**Read first:** steps 1, 3, 4, 8, 12, and section 3.
**Build `attacks/impersonation.py`** using only the public API, as an outside attacker:
1. Request claiming the victim's id, signed with the attacker's key.
2. Replay of a captured valid request.
3. Captured request with a changed body.
4. Registering the victim's public key or id.
5. Registering a lookalike name.
6. A registered attacker submitting work for the victim's contract.

For each print: what was tried, the response, victim score before and after, attacker score before and after. Penalise the attacker only where the request is authenticated as the attacker (case 6: add 3 to b). Anonymous forgeries are logged only; say so honestly.
**Tests:** all six blocked, victim unchanged.
**Affects:** 11, 19. State the limit: a stolen private key defeats this; the remedy is operator suspension.

### Step 14: Attack 2, fake reviews
**Read first:** steps 3, 8, 11, 12.
**Build `attacks/fake_reviews.py`:** the attacker tries: review without a contract; self-review; review from a second agent of the same owner; 20 new unverified owners with sybil agents creating contracts and praise; repeated reviews; and **two verified owners colluding** with real verified work.
Print score before and after each. The first five must gain nothing. Collusion **will gain a small, capped amount**. Report it as partly getting through, with the measured numbers, and explain why: the network cannot prove two verified owners are independent.
**Tests:** assert zero gain for the first five and the cap for the sixth.
**Affects:** 11, 12, 19.

### Step 15: Attack 3, bad work
**Read first:** steps 5, 7, 8, 11.
**Build `attacks/bad_work.py`:** a malicious agent registers with an attractive profile, gets selected through normal discovery (no rigging), and returns: wrong totals, empty "done", correct schema with invented prose numbers, and nothing until timeout. Show each rejection, the score dropping, quarantine, reassignment to an honest agent, and the job still completing. Include a "sleeper" that works honestly first and then cheats.
**Tests:** no bad output ever reaches the next stage.
**Affects:** 6, 8, 11.

### Step 16: Bonus, mystery shopper probes
**Read first:** steps 7, 8, 11, 15.
**Idea:** shops send anonymous "mystery shoppers" to check staff. The hub sends agents test jobs with known answers that look the same as real jobs, to catch bad agents before real work depends on them.
**Build:** the operator or a timer probes newcomers and random agents. To the worker, a probe is indistinguishable from a normal job (same shape, ids and requester style). Passes add only 0.25 weight (with pair decay), so probes cannot be farmed. Failures count fully. The dashboard and audit label probes for humans only.
**Tests:** agent-facing payload has no probe marker; a bad newcomer is quarantined by probes alone.
**Record as limitation:** a clever agent might still guess from timing or data patterns.
**Affects:** 11, 15, 17.
**Update `check`** to include all attacks. **🔵 Milestone M4: commit.**

### Step 17: Dashboard (minimal)
**Read first:** `design.md`, then steps 3, 5, 8, 11, 16.
**Build one page only:**
1. Agent cards: name, owner, capabilities, permissions, score, status, Suspend/Resume.
2. Activity timeline: who did what and why, newest first.
3. Controls: Run task, Stop all / Resume.

Nothing else: no login system, charts, settings, themes picker or animations. Refresh by polling every 2 s. Admin buttons need the admin token. Render all agent text with `textContent`, never `innerHTML`. Usable on a narrow screen.
**Tests:** API behind each button; a name containing `<script>` is shown as text. Open the page in a browser if you can.
**Affects:** 5, 19.

### Step 18: Hardening and code quality
**Read first:** section 3 and the whole Feature Inventory.
**Do:** review each invariant against the code and add missing tests. Check: size limits, rate limit on anonymous registration, clean error messages, race conditions on submit and nonce, no secrets in git history, hub binds to 127.0.0.1. Remove dead code. Add short docstrings and type hints. Then act as a hostile judge, try new ways to break it, fix what you can and record what you cannot.
**Affects:** everything, so run the full check after each change.

### Step 19: Documentation and demo material
**Read first:** section 1, all attack steps, `PROGRESS.md`.
**Write:**
- `README.md` (for judges): what it is, setup from zero, every command, expected output.
- `REPORT.md`, **one page**: design, why reputation is hard to cheat, a table of attack results with real numbers, what was left out and why, bonus and its origin, AI log summary.
- `DEMO.md`: a 3 to 5 minute script for recording, plus saved terminal output of demo and attacks.
- `CODE_TOUR.md`: each file in two lines, the flow of one request, and five likely live changes (for example, a new task type or a different reputation weight) with where to make them.
**Done when:** every number in the documents matches a fresh run.
**Affects:** none.

### Step 20: Final audit
**Read first:** this whole guide and `PROGRESS.md`.
**Do:** clone into a clean folder, follow `README.md` exactly, and run `check`, `demo`, `attack all`, `serve`. Tick every requirement in section 1 with its evidence in `PROGRESS.md`. Scan for secrets.
**🔵 Milestone M5: final commit.** Then give the human a short summary: what works, what does not, and what they must still do themselves (record the demo video, push if there is no remote, study `CODE_TOUR.md`).

---

## 5. Priority if time or resources run short
Keep the project runnable at all times. Order of importance: steps 0 to 15, then 19, 17, 16, 18. If you stop early, still write an honest `README.md` and `REPORT.md` saying what is missing.
