# Agent Firewall Approval Console

Next.js App Router console for the Agent Firewall gateway.

- **Approval queue** - held calls, why they were paused, required roles, redacted or decrypted arguments (role-scoped), approve/reject with a comment.
- **Tool calls** - searchable history with decisions, matched rules, risk judge output, rechecks and results.
- **Audit trail** - hash-chain verification, search, CSV export, and per-event payloads.

Everything is enforced server-side by the FastAPI gateway; this UI never sees tool credentials.

## Run locally

```bash
# terminal 1: start the gateway
python scripts/seed_demo.py
uvicorn gateway.main:app --reload

# terminal 2: start the console
cd console
npm install
npm run dev
```

Open <http://localhost:3000>, keep the gateway URL as `http://127.0.0.1:8000`, and paste an
operator token printed by `scripts/seed_demo.py`:

| Role | Use it to |
| --- | --- |
| `finance_lead` | approve or reject large refunds and budget/rate escalations |
| `security_engineer` | approve risk-judge escalations and publish/simulate policy |
| `auditor` | verify the hash chain and export audit events |
| `admin` | manage policies, audit, and view everything |

Tokens are kept in the tab's `sessionStorage`. The console is a local-development UI for the v0.1
API; production authentication moves to OIDC and short-lived sessions.

## Configuration

Copy `.env.example` to `.env.local` if the gateway is not at `http://127.0.0.1:8000`:

```bash
NEXT_PUBLIC_API_BASE_URL=http://127.0.0.1:8000
```

## Checks

```bash
npm run typecheck
npm run build
```
