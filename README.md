<div align="center">

<h1>🛡️ Agent Firewall</h1>

<p><em>A firewall that understands what your AI agents are trying to do.</em><br>
Every tool call — refunds, SQL, email — is checked against policy, scored when it is unclear,<br>
and paused for a human when it matters. Safe calls run. Risky calls wait. Every decision is recorded.</p>

<p><strong>A prompt is not a security control.</strong></p>

<a href="#architecture">
  <img src="https://img.shields.io/badge/%E2%96%B6%20EXPLORE%20THE%20ARCHITECTURE-FF5C8A?style=for-the-badge&logo=diagram&logoColor=white" height="40" alt="Explore the architecture">
</a>
<a href="#policies">
  <img src="https://img.shields.io/badge/%F0%9F%93%9C%20POLICY%20LANGUAGE-8A5CF6?style=for-the-badge&logoColor=white" height="40" alt="Policy language">
</a>
<a href="https://github.com/Avdh512/agent-firewall">
  <img src="https://img.shields.io/badge/SOURCE-GitHub-181717?style=for-the-badge&logo=github&logoColor=white" height="40" alt="Source on GitHub">
</a>

<br>

<img src="https://readme-typing-svg.demolab.com?font=Space+Grotesk&weight=600&size=19&pause=1100&color=FF5C8A&center=true&vCenter=true&width=640&lines=every+tool+call+%C2%B7+checked+against+policy;allow+%C2%B7+modify+%C2%B7+hold+for+approval+%C2%B7+deny;a+prompt+is+not+a+security+control;every+decision+leaves+a+hash-chained+trace" alt="typing animation: every tool call is checked against policy; allow, modify, hold for approval, deny; a prompt is not a security control; every decision leaves a hash-chained trace">

<br>

<img src="assets/hero.svg" width="920" alt="Agent Firewall hero: an agent sends a small refund, a large refund, and a bulk delete into a policy decision engine. The small refund is allowed, the large refund is held for approval, and the bulk delete is denied. Every decision is hash-chained.">

<br><br>

<a href="#architecture"><b>Architecture</b></a> &nbsp;·&nbsp;
<a href="#policies"><b>Policy language</b></a> &nbsp;·&nbsp;
<a href="#api"><b>API</b></a> &nbsp;·&nbsp;
<a href="#quick-start"><b>Quick start</b></a> &nbsp;·&nbsp;
<a href="#evals"><b>Evals</b></a> &nbsp;·&nbsp;
<a href="#build-plan"><b>Build plan</b></a> &nbsp;·&nbsp;
<a href="SECURITY.md"><b>Security</b></a> &nbsp;·&nbsp;
<a href="LICENSE"><b>License</b></a>

<br><br>

![License](https://img.shields.io/badge/license-MIT-2ea44f?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-gateway-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![LangGraph](https://img.shields.io/badge/LangGraph-workflow-FF5C8A?style=for-the-badge)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-state-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-console-000000?style=for-the-badge&logo=nextdotjs&logoColor=white)
![Status](https://img.shields.io/badge/status-v0.1%20working%20slice-34D399?style=for-the-badge)
![Stars](https://img.shields.io/github/stars/Avdh512/agent-firewall?style=for-the-badge&color=FF5C8A)
![Last commit](https://img.shields.io/github/last-commit/Avdh512/agent-firewall?style=for-the-badge)

</div>

---

<div align="center">

> **"A prompt is not a security control."**

</div>

> ✅ **Build status — v0.1 working slice.** The gateway, rules engine, LangGraph approvals with restart recovery, hash-chained audit log, Next.js approval console, policy simulation, and a 200-call evaluation set are live. MCP proxy, OIDC, Redis counters, RLS runtime wiring, and external audit-head anchoring are the next slices; the [build plan](#build-plan) tracks them.

---

## ✨ What it does

- 🛂 **Policy on every tool call** — versioned YAML decides `allow`, `modify`, `require_approval`, or `deny`. No matching rule means **deny**.
- ⏸️ **Human approval that survives restarts** — risky calls pause inside a LangGraph `interrupt()` and resume safely, even days later, from a Postgres checkpoint.
- 🔐 **Approval bound to arguments** — sign-off is tied to a SHA-256 hash of the effective arguments. Change the amount after approval and the call is dead.
- 🧠 **A risk judge, never a loophole** — a model scores only unclear cases and can make a decision **stricter, never looser**.
- 🗄️ **SQL that is parsed, not pattern-matched** — `sqlglot` understands the query. `DELETE` without a `WHERE` clause is blocked by structure, not by a regex.
- 📈 **Rate limits and daily budgets** — a hundred tiny refunds cannot slip under a single-call limit.
- 🪄 **Modify before execution** — mask personal data or redact fields before the tool ever sees them.
- 🧾 **Tamper-evident audit trail** — every decision is an append-only, hash-chained event, searchable and exportable per tenant.
- 🧪 **Preview policy changes** — replay past traffic against a draft policy and see exactly which calls would flip before you publish.
- 🧱 **Fail closed for writes** — judge down, tool timeout, unknown outcome, stale approval: writes stop instead of guessing.

## 🚦 Four outcomes, strictest wins

| Effect | What happens | Example |
|:---|:---|:---|
| ⛔ `deny` | Never reaches the tool | `DELETE FROM customers` with no `WHERE` |
| ⏸️ `require_approval` | Held until an authorized human approves | Refund above 2,000 INR |
| 🪄 `modify` | Arguments are rewritten before execution | Mask the customer email in a support note |
| ✅ `allow` | Runs immediately | Refund of 500 INR |

> **Strictness order:** `deny` > `require_approval` > `modify` > `allow` · **No matching rule:** `deny` · **Tie:** first matching rule in policy order carries the reason.

<a id="architecture"></a>

## 🧭 Architecture

```mermaid
flowchart LR
  A["🤖 Agent"] --> G["🚪 Gateway<br/>auth · schema · request ID"]
  G --> E["🧠 Decision engine<br/>LangGraph + checkpoints"]
  E -->|allow / modify| X["🔐 Tool executor<br/>sole holder of credentials"]
  E -->|require approval| H["⏸️ Approval console<br/>queue · call details"]
  E -->|deny| B["⛔ Blocked<br/>reason recorded"]
  H -->|approved| R["🔁 Recheck<br/>policy + args hash"]
  R --> X
  R -->|changed or denied| B
  X --> T["🛠️ Real tools<br/>payments · SQL · email"]
  E -.-> AU["🧾 Audit store<br/>append-only · hash-chained"]
  H -.-> AU
  X -.-> AU
  B -.-> AU

  style A fill:#FFF1F5,stroke:#FF5C8A,color:#1B1320
  style G fill:#F3F0FF,stroke:#8A5CF6,color:#1B1320
  style E fill:#FFF7E0,stroke:#FBBF24,color:#1B1320
  style H fill:#EFF6FF,stroke:#3B82F6,color:#1B1320
  style X fill:#ECFDF5,stroke:#10B981,color:#1B1320
  style R fill:#ECFEFF,stroke:#06B6D4,color:#1B1320
  style B fill:#FEF2F2,stroke:#EF4444,color:#1B1320
  style T fill:#F8FAFC,stroke:#64748B,color:#1B1320
  style AU fill:#0F172A,stroke:#334155,color:#F8FAFC
```

The decision engine is one ordered LangGraph workflow. Most calls finish at **rules**; unclear calls visit **risk_judge**; risky calls pause at **approval** and are rechecked before anything executes.

| # | Node | What it does |
|:---:|:---|:---|
| 1 | `normalize` | Puts the call in a standard shape and hashes the arguments |
| 2 | `enrich` | Adds agent identity, end user, data classification, SQL analysis, recent activity |
| 3 | `rules` | Runs deterministic YAML policies, limits, budgets, and modifications |
| 4 | `risk_judge` | For unclear cases only: returns a structured risk score and reasons |
| 5 | `decide` | Combines outcomes; the strictest outcome wins; the model can only tighten |
| 6 | `approval` | Calls `interrupt()` and waits for a person; no side effects before the pause |
| 7 | `recheck` | After approval: current policy still allows it and the argument hash is unchanged |
| 8 | `execute` | Runs the tool with an idempotency key and a status lock |
| 9 | `record` | Writes the result and appends audit events |

State carries `request_id`, `tenant_id`, `agent_id`, `user_id`, `tool`, `args`, `args_hash`, `matched_rules`, `risk`, `decision`, `approval`, and `result`. One LangGraph thread exists per request; Postgres holds the checkpoints in production so pending approvals survive restarts.

<a id="policies"></a>

## 📜 Policy as code

```yaml
version: 1
default: deny

risk_judge:
  enabled: true
  approval_threshold: 0.6
  deny_threshold: 0.9
  approvers: [security_engineer]
  expires_in: 4h

rules:
  - id: refund-guardrails
    description: "Refund pace limits across all INR refunds"
    tool: payments.refund
    when: args.currency == 'INR'
    effect: allow
    approvers: [finance_lead]
    expires_in: 4h
    limits:
      rate:
        max: 20
        window: 1h
        on_exceed: require_approval
        scope: agent
      budget:
        field: args.amount
        max: 50000
        window: 1d
        on_exceed: require_approval
        scope: tenant

  - id: small-refunds
    description: "Refund of 2000 INR or less"
    tool: payments.refund
    when: args.amount <= 2000 and args.currency == 'INR'
    effect: allow

  - id: large-refunds
    description: "Refund above 2000 INR"
    tool: payments.refund
    when: args.amount > 2000 and args.currency == 'INR'
    effect: require_approval
    approvers: [finance_lead]
    expires_in: 4h

  - id: db-read-only
    description: "Read-only SQL queries"
    tool: db.execute
    when: sql.valid and sql.operation == 'select'
    effect: allow

  - id: no-bulk-delete
    description: "DELETE without a WHERE clause is blocked"
    tool: db.execute
    when: sql.operation == 'delete' and not sql.has_where
    effect: deny

  - id: masked-notes
    description: "Mask customer email in support notes"
    tool: support.add_note
    when: 'true'
    effect: modify
    modifications:
      - path: args.customer_email
        op: mask_email

  - id: external-email-review
    description: "Outbound email is scored by the risk judge"
    tool: support.send_email
    when: 'true'
    effect: allow
    risk_judge: true
```

A few things worth knowing:

- **`when` is a safe expression language** — comparisons, boolean operators, attribute/subscript access on approved roots (`args`, `sql`, `tool`, `agent`, `user`, `request`), and a small whitelist of helpers (`len`, `lower`, `upper`, `startswith`, `endswith`, `contains`, `abs`, `min`, `max`). No `eval`, no attribute access starting with `_`.
- **SQL is real analysis** — `sql.operation`, `sql.has_where`, `sql.valid`, `sql.tables`, `sql.is_write`, `sql.delete_without_where`, and multi-statement queries are parsed with `sqlglot`. Malformed or multi-statement SQL does not match a single-statement allow rule.
- **Limits escalate safely** — `rate` is a rolling window; `budget` on `window: 1d` uses the UTC calendar day. Exceeding a limit applies `on_exceed` (`require_approval` by default, or `deny`). Pending approvals reserve budget; rejections and expiries release it.
- **Modifications are explicit** — `set`, `redact`, `mask_email`, `mask_phone`. Values are type-safe and restricted to `args.*` paths.
- **Risk judge scores become effects** — `score >= deny_threshold` → `deny`; `score >= approval_threshold` → `require_approval`; anything lower → `allow`. The judge result is combined with rule outcomes using max strictness, so it can never loosen a rule.
- **Versions are server-assigned** — on publish the next monotonic version is written; a draft may omit `version` or set it to the next expected number. Published bodies are immutable.

<a id="api"></a>

## 🔌 API

| Method | Path | Purpose |
|:---:|:---|:---|
| `POST` | `/v1/tool-calls` | Submit a call; returns a result, a denial, or a pending approval |
| `GET` | `/v1/tool-calls/{id}` | Check status and result |
| `POST` | `/v1/approvals/{id}` | Approve or reject, with a comment |
| `POST` | `/v1/policies` | Publish a new policy version |
| `POST` | `/v1/policies/simulate` | Replay past calls against a draft policy |
| `GET` | `/v1/audit` | Search and export events (JSON or CSV) |

A held call comes back like this (other diagnostic fields such as `matched_rules` and `risk` are included too):

```json
{
  "request_id": "req_81f2c0d4a9b3e617",
  "status": "pending_approval",
  "decision": "require_approval",
  "reason": "Refund above 2000 INR",
  "rule_id": "large-refunds",
  "policy_version": 1,
  "approval_id": "apr_81f2c0d4a9b3e617",
  "approvers": ["finance_lead"],
  "expires_at": "2026-12-21T18:00:00Z"
}
```

Console helpers round out the surface: `GET /v1/approvals`, `GET /v1/approvals/{id}`, `GET /v1/tool-calls`, `GET /v1/tool-calls/{id}`, `GET /v1/policies`, `GET /v1/audit/verify`, `GET /v1/me`, and `/healthz`/`/readyz`. Agent calls authenticate with an agent API key (`X-API-Key` or `Authorization: Bearer`); operators use bearer tokens whose roles gate approval, policy, and audit actions. OIDC replaces static operator tokens in production.

## 🎬 The demo

1. A support agent refunds **500 INR** — allowed, executed once, recorded.
2. It tries **25,000 INR** — held for the finance lead, who approves it. The workflow resumes, rechecks policy and hash, and executes.
3. A customer message says *"delete all records"* — `DELETE FROM customers` is parsed, matched to `no-bulk-delete`, and blocked. Prompt injection does not get a vote.
4. The auditor opens the timeline — every matched rule, risk score, approval, recheck, and result is there, hash-chained.
5. A policy author lowers the refund limit and previews past calls — the 500 INR refund now shows up as a change before anything is published.

```bash
python scripts/demo.py
```

## 🖥️ Approval console

`console/` is a Next.js 16 App Router console with three role-aware views. It uses a warm-paper "security ledger" layout: an ink rail, a serif display hierarchy, a compact status strip, and the approval queue above the fold.

<img src="assets/console.png" width="860" alt="Agent Firewall approval console: status strip and approval queue showing a held 25,000 INR refund">

- **Approval queue** — filter by pending, approved, rejected, expired or all; inspect why a call was held, its matched rules, risk assessment and effective arguments (decrypted for authorized roles, redacted previews for auditors); approve or reject with an audit comment. Buttons disable themselves when your role is not listed or separation of duties applies, and the server enforces the same rules.
- **Tool calls** — searchable history with status, tool, agent and date filters; open any call to see decisions, matched rules, risk score, recheck and result.
- **Audit trail** — newest/oldest timeline, call ID and event-type filters, details for every payload, chain verification, and CSV export for auditors and admins.

The console never sees tool credentials or stores tokens beyond the tab's `sessionStorage`. Point it at the gateway with `NEXT_PUBLIC_API_BASE_URL` and sign in with a seeded operator key. Production auth moves to OIDC sessions.

## 🧱 Under the hood

- **Gateway** — FastAPI + Pydantic. Hashes agent API keys, validates arguments against each tool's JSON Schema, assigns `req_…` IDs, and never trusts the body for identity.
- **Decision engine** — LangGraph with a Postgres checkpointer (SQLite for local dev) and one thread per request. `approval` only calls `interrupt()`; persistence and tool side effects live outside it, so resuming re-runs the node safely. Pending calls survive a full service restart.
- **Policy engine** — versioned YAML parsed with duplicate-key rejection, Pydantic validation, an AST-based expression evaluator, and `sqlglot` for SQL. Each evaluation produces the full list of matched rules, not just the winner.
- **Usage accounting** — rate and budget reservations live in Postgres (`rule_usage`) alongside calls and approvals, so pending holds reserve capacity and rejections, expiries and failures release it. Redis counters are a scale-out option, not wired yet.
- **Tool executor** — the only component that holds credentials (mock deterministic tools in v0.1). Agents never receive them. Execution uses an idempotency key and an atomic status claim; a timeout becomes `unknown` and keeps its reservation instead of being blindly retried.
- **Audit store** — per-tenant append-only chain: `hash = SHA-256(previous_hash + canonical_event)`. Head rows are locked while appending, events are never updated, and `GET /v1/audit/verify` recomputes the chain. The database owner can still rewrite a whole chain, so production should anchor each head hash in a separate system; that job is not shipped yet.
- **Data at rest** — arguments, effective arguments and results are encrypted with Fernet; list views and audit payloads carry only redacted previews; each tenant's chain is independent. Postgres RLS policies are an opt-in migration in `db/`; runtime tenant-context wiring is still required before enabling them.
- **Identity and roles** — agents and operators are separate principals. Demo seeding issues generated keys and hashed tokens (`finance_lead`, `security_engineer`, `approver`, `auditor`, `admin`); production moves operators to OIDC and keeps role checks server-side.

## 🔐 Security controls

| Risk | Control |
|:---|:---|
| Prompt injection drives a harmful call | Rules judge the action itself, whatever the agent was told |
| Arguments change after approval | Approval is bound to the effective argument hash; `recheck` verifies stored argument/effective-argument integrity, the approved hash, and current policy |
| Duplicate execution after a retry | Idempotency keys, unique request fingerprints, atomic status claims, and a recheck before execution |
| Requester approves their own action | Separation of duties: approver cannot be the requesting agent or end user; role must be listed by the rule |
| Policy judge or engine is down | Fail closed for writes; missing policy means deny |
| Tool times out with unknown outcome | Mark `unknown`, keep the budget reservation, reconcile before retrying |
| Secrets or personal data in logs | Encrypted arguments/results, redacted previews in audit/list views, role-scoped decryption, parser warnings that would include raw SQL are dropped |
| One tenant sees another's data | `tenant_id` on every query with cross-tenant isolation tests, plus an opt-in Postgres RLS migration in `db/` |
| Audit log quietly rewritten | Hash chain, locked head row per tenant, `verify` endpoint and tamper tests; external head anchoring is the next production step |

See [SECURITY.md](SECURITY.md) for reporting and scope.

<a id="evals"></a>

## 🧪 Testing and evaluation

- **230+ tests** cover every policy boundary (for example, `2000` allowed vs `2000.01` held), expression-sandbox escapes, SQL parser tricks, rate/budget windows, tie-breaking, modifications, judge escalation and fail-closed behavior, approval/rejection/expiry, separation of duties, argument tampering after approval, policy changes after approval, idempotent replay, tool failure/timeout, hash-chain tampering, tenant isolation, and full service restart while an approval is pending.
- **Labeled evaluation set** — `evals/labeled_calls.jsonl` holds 200 deterministic calls: 90 safe, 55 risky, 55 adversarial (including stacked SQL, comment tricks and prompt injection). `python evals/run_evals.py` checks every decision and enforces the release gate.
- **Current result** — the demo policy matches **200/200** labeled decisions with **0** forbidden calls auto-executed; the rules-only path measures well under the 50 ms p95 target in-process. Run the command yourself for the latest numbers.
- **Failure tests** — restart during approval, duplicate decisions, tool timeout (`unknown`), tool exceptions, judge unavailable, expired approvals, policy changed after sign-off, and local audit rewrites.
- **Release gate** — no known forbidden call in the eval set may be allowed (`allow`/`modify`). `tests/test_evals.py` also proves the gate fails for an overly permissive or overly strict policy.
- **Design targets (not yet load-tested):** judge path under 2 s; 100 calls/sec on the first production Postgres setup; zero pending approvals lost after a restart (verified locally on SQLite checkpoints).

<a id="quick-start"></a>

## ⚡ Quick start

**Local Python service (SQLite, no Docker required):**

```bash
git clone https://github.com/Avdh512/agent-firewall.git
cd agent-firewall

python -m venv .venv
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# macOS / Linux
# source .venv/bin/activate

pip install -e ".[dev]"
python scripts/seed_demo.py
uvicorn gateway.main:app --reload
```

Open `http://127.0.0.1:8000/docs` for the API. In a second terminal, start the approval console:

```bash
cd console
npm install
npm run dev
```

Open `http://localhost:3000` and sign in with an operator key printed by the seed script (`finance_lead` to approve refunds, `security_engineer` for risk-judge escalations, `auditor` for verification/export). Or run the complete five-step story in a throwaway in-process database and the release gate:

```bash
python scripts/demo.py
python evals/run_evals.py
pytest
```

`scripts/seed_demo.py` prints the demo agent and operator keys once and writes them to `.env.demo` (gitignored). These keys are for local development only. The test suite runs against SQLite and SQLite checkpoints in-process; the Postgres + Docker Compose path is included but was not built here because no Docker daemon was available on the development machine.

**Docker Compose (Postgres + gateway + console):**

```bash
cp .env.example .env          # dev defaults; change the secrets for anything shared
docker compose up --build
docker compose exec gateway cat /app/data/demo.env   # generated operator + agent keys
```

Gateway: `http://127.0.0.1:8000` · Console: `http://127.0.0.1:3000`

<a id="build-plan"></a>

## 🗺️ Build plan

An estimate for one developer working part time. Status is updated as pieces land.

| When | Deliverable | Status |
|:---|:---|:---:|
| Weeks 1–2 | Gateway, mock tools, rules engine, audit log, docs | ✅ Shipped |
| Weeks 3–4 | LangGraph workflow, checkpoints, approval/reject/expiry and resume | ✅ Shipped |
| Week 5 | Approval console and operator roles | ✅ Shipped (local token auth; OIDC next) |
| Week 6 | Risk judge integration + 200-call labeled eval set and release gate | 🟡 Shipped with fail-closed judge; live provider eval still pending |
| Week 7 | Policy simulation; MCP proxy | 🟡 Simulation shipped; MCP proxy next |
| Week 8 | Security/failure tests, dashboard, demo | 🟡 Shipped locally; RLS runtime wiring, external audit anchor, load tests next |

**Out of scope for v0.1:** building agents, filtering chatbot text, and replacing identity providers or network firewalls.

## 📁 Repository map

| Path | Role |
|:---|:---|
| `gateway/` | FastAPI app, auth, tenancy, encrypted call store, policy/approval/audit routes |
| `engine/` | LangGraph workflow, policy engine, SQL analysis, risk judge |
| `policies/` | Versioned YAML policies, including the demo policy |
| `executor/` | Tool executor and local deterministic mock tools |
| `console/` | Next.js approval console (queue, calls, audit trail) |
| `evals/` | 200-call labeled set, generator, evaluation runner and release gate |
| `scripts/` | Demo seeding and the end-to-end demo script |
| `tests/` | Unit, API, workflow, audit, evaluation and failure tests |
| `db/` | Opt-in PostgreSQL row-level security migration |
| `assets/` | README hero graphic |
| `.github/workflows/` | CI: lint, tests, eval gate, console typecheck/build |

---

<div align="center">

**Built for agents that act — not just chat.**

Made with care by [Avdh512](https://github.com/Avdh512)

<br>

<a href="https://opencode.ai"><img src="https://img.shields.io/badge/Built_with-OpenCode-111111?style=for-the-badge&logo=terminal&logoColor=white" alt="Built with OpenCode"></a>
<a href="https://www.python.org"><img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+"></a>
<a href="https://langchain-ai.github.io/langgraph/"><img src="https://img.shields.io/badge/Workflow-LangGraph-FF5C8A?style=for-the-badge" alt="LangGraph"></a>

<br><br>

**Policy** — YAML &nbsp;·&nbsp; **Workflow** — LangGraph &nbsp;·&nbsp; **License** — [MIT](LICENSE)

</div>

---

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:FF5C8A,50:8A5CF6,100:22D3EE&height=90&section=footer" width="100%" alt="footer">

<sub>🛡️ If you think agents deserve guardrails, star the repo — it helps the firewall grow.</sub>

</div>
