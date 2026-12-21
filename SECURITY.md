# Security Policy

Agent Firewall sits between AI agents and the tools they use, so security reports are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Use GitHub's private vulnerability reporting:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Include the affected endpoint or module, reproduction steps, impact, and any suggested fix.

You can also open a draft advisory directly: <https://github.com/Avdh512/agent-firewall/security/advisories/new>

## In scope

- Authentication or authorization bypass on agents, operators, or approval actions
- A way to make a tool call bypass policy, approval, or the argument-hash binding
- Tenant isolation failures or cross-tenant data access
- Audit-log tampering or hash-chain forgery
- Leakage of secrets, tool credentials, or personal data through logs or API views
- Policy-language sandbox escapes (for example, arbitrary code execution through `when`)
- Duplicate tool execution caused by retries or a race

## Design commitments

- Writes fail closed when policy, the risk judge, or an approval is unavailable or stale.
- Approval is bound to the effective argument hash, not just a request ID.
- The requesting agent or end user cannot approve their own action.
- Tool credentials belong to the executor, not to agents.
- Arguments are encrypted at rest, and audit views are redacted by role.
- Audit events are append-only and hash-chained per tenant.

## Development note

The repository is in early development. No production deployment is supported yet; default demo keys and local checkpoints are for development only.
