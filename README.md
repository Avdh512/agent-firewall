# Agent Firewall

Agent Firewall is a policy-enforcing gateway between AI agents and the tools they use. Every tool call is checked against versioned policy, then allowed, modified, held for human approval, or blocked. Every decision is recorded in a hash-chained audit log.

> Status: early development. The repository currently contains the initial scaffold; the v0.1 vertical slice is being built.

## Why

Agents can send email, move money, and change databases, but their limits often live only in a prompt. A prompt is not a security control.

Agent Firewall moves those limits into deterministic policy and makes every decision explainable.

## Architecture

```text
Agent -> Gateway -> Decision engine (LangGraph) -> Tool executor -> Real tool
                         |
             Approval console + audit store
```

- **Gateway** (`gateway/`): FastAPI API. Authenticates agents, validates tool arguments, tracks request IDs.
- **Decision engine** (`engine/`): LangGraph workflow. Normalizes, enriches, applies rules, scores unclear cases with an optional risk judge, decides, pauses for approval when needed, rechecks policy and argument hash, then executes.
- **Policies** (`policies/`): versioned YAML.
- **Executor** (`executor/`): the only component that holds tool credentials.
- **Console** (`console/`): Next.js approval queue and audit timeline.
- **Evals** (`evals/`): labeled call sets, policy simulations, and release gates.
- **Tests** (`tests/`): unit, API, workflow, and failure tests.

## Planned API

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/v1/tool-calls` | Submit a tool call |
| `GET` | `/v1/tool-calls/{id}` | Check status and result |
| `POST` | `/v1/approvals/{id}` | Approve or reject a held call |
| `POST` | `/v1/policies` | Publish a new policy version |
| `POST` | `/v1/policies/simulate` | Replay past calls against a draft policy |
| `GET` | `/v1/audit` | Search and export audit events |

## Policy sketch

```yaml
version: 3
default: deny
rules:
  - id: small-refunds
    tool: payments.refund
    when: args.amount <= 2000 and args.currency == 'INR'
    effect: allow
  - id: large-refunds
    tool: payments.refund
    when: args.amount > 2000
    effect: require_approval
    approvers: [finance_lead]
    expires_in: 4h
  - id: no-bulk-delete
    tool: db.execute
    when: sql.operation == 'delete' and not sql.has_where
    effect: deny
```

## License

MIT
