"use client";

import { useEffect, useState } from "react";
import { ApiClient, describeError } from "../lib/client";
import type { Principal } from "../lib/types";
import { ErrorBanner, ShieldMark } from "./ui";

const DEFAULT_API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "http://127.0.0.1:8000";

export default function Login({
  onAuthenticated,
}: {
  onAuthenticated: (client: ApiClient, principal: Principal) => void;
}) {
  const [apiBase, setApiBase] = useState(DEFAULT_API_BASE);
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function connect(baseValue: string, tokenValue: string) {
    const trimmedToken = tokenValue.trim();
    const trimmedBase = baseValue.trim().replace(/\/+$/, "");
    if (!trimmedToken) {
      setError("Paste an operator token to continue.");
      return;
    }
    if (!/^https?:\/\//i.test(trimmedBase)) {
      setError("The gateway URL should start with http:// or https://");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const client = new ApiClient(trimmedBase, trimmedToken);
      const principal = await client.me();
      if (principal.kind !== "operator") {
        setError("This console needs an operator token. Agent keys can only submit tool calls.");
        sessionStorage.removeItem("af_token");
        return;
      }
      sessionStorage.setItem("af_api_base", trimmedBase);
      sessionStorage.setItem("af_token", trimmedToken);
      onAuthenticated(client, principal);
    } catch (err) {
      sessionStorage.removeItem("af_token");
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    const savedBase = sessionStorage.getItem("af_api_base") || DEFAULT_API_BASE;
    const savedToken = sessionStorage.getItem("af_token");
    setApiBase(savedBase);
    if (savedToken) {
      setToken(savedToken);
      void connect(savedBase, savedToken);
    }
    // Restore a tab-scoped session once on mount.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <main className="login-shell">
      <section className="login-story" aria-label="About Agent Firewall">
        <div className="story-brand">
          <div className="story-mark">
            <ShieldMark size={28} />
          </div>
          <span>Agent Firewall</span>
        </div>

        <div className="story-main">
          <h1 className="story-title">Every tool call has a verdict.</h1>
          <p className="story-copy">
            A policy gateway between AI agents and the tools they use. Low-risk calls run. Risky
            calls pause for a person. Every decision is recorded and verifiable.
          </p>
        </div>

        <div className="story-foot" aria-label="How a call moves">
          <span>Policy</span>
          <span>Approval</span>
          <span>Execution</span>
          <span>Audit</span>
        </div>
      </section>

      <section className="login-panel" aria-label="Operator sign in">
        <div className="login-box">
          <h2 className="login-form-title">Operator sign in</h2>
          <p className="login-form-sub">
            Review held tool calls for your tenant. Use a key printed by{" "}
            <code>scripts/seed_demo.py</code>.
          </p>

          <form
            className="login-form"
            onSubmit={(event) => {
              event.preventDefault();
              void connect(apiBase, token);
            }}
          >
            <label className="field">
              <span className="field-label">Gateway URL</span>
              <input
                className="input"
                value={apiBase}
                onChange={(event) => setApiBase(event.target.value)}
                placeholder="http://127.0.0.1:8000"
                spellCheck={false}
                autoComplete="url"
              />
            </label>
            <label className="field">
              <span className="field-label">Operator token</span>
              <input
                className="input"
                type="password"
                value={token}
                onChange={(event) => setToken(event.target.value)}
                placeholder="af_op_..."
                spellCheck={false}
                autoComplete="off"
              />
            </label>
            <ErrorBanner message={error} />
            <button className="btn btn-primary btn-block" type="submit" disabled={busy}>
              {busy ? "Connecting..." : "Connect to the gateway"}
            </button>
          </form>

          <div className="login-help">
            <p>
              <strong>Roles.</strong> <code>finance_lead</code> decides refunds,{" "}
              <code>security_engineer</code> handles risk escalations, <code>auditor</code> verifies
              and exports the chain, and <code>admin</code> sees every view.
            </p>
            <p>
              Tokens stay in this tab&apos;s <code>sessionStorage</code> and are sent only to the
              gateway above. Local demo keys only.
            </p>
          </div>
        </div>
        <p className="login-foot">Agent Firewall v0.1</p>
      </section>
    </main>
  );
}
