"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import ApprovalsPanel from "../components/ApprovalsPanel";
import AuditPanel from "../components/AuditPanel";
import CallsPanel from "../components/CallsPanel";
import Login from "../components/Login";
import {
  IconInbox,
  IconLedger,
  IconList,
  IconRefresh,
  IconSignOut,
  ShieldMark,
} from "../components/ui";
import { ApiClient } from "../lib/client";
import { humanize } from "../lib/format";
import type { Principal } from "../lib/types";

type Tab = "approvals" | "calls" | "audit";
type ToastKind = "success" | "error" | "info";
type Toast = { id: number; kind: ToastKind; message: string };
type ChainState = "valid" | "invalid" | "restricted" | "unknown";
type Summary = {
  pending: number | null;
  calls: number | null;
  auditTotal: number | null;
  chain: ChainState;
};

type Session = { client: ApiClient; me: Principal };

const EMPTY_SUMMARY: Summary = { pending: null, calls: null, auditTotal: null, chain: "unknown" };
const TABS: Tab[] = ["approvals", "calls", "audit"];

const TAB_META: Record<Tab, { title: string; subtitle: string }> = {
  approvals: {
    title: "Approvals",
    subtitle: "Held tool calls waiting on a human decision.",
  },
  calls: {
    title: "Tool calls",
    subtitle: "Every decision, matched rule and result in this tenant.",
  },
  audit: {
    title: "Audit trail",
    subtitle: "Search, verify and export the hash-chained event log.",
  },
};

function tabCount(tab: Tab, summary: Summary): number | null {
  if (tab === "approvals") return summary.pending;
  if (tab === "calls") return summary.calls;
  return null;
}

function TabIcon({ tab }: { tab: Tab }) {
  if (tab === "approvals") return <IconInbox />;
  if (tab === "calls") return <IconList />;
  return <IconLedger />;
}

export default function Page() {
  const [session, setSession] = useState<Session | null>(null);
  const [tab, setTab] = useState<Tab>("approvals");
  const [summary, setSummary] = useState<Summary>(EMPTY_SUMMARY);
  const [refreshTick, setRefreshTick] = useState(0);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const toastCounter = useRef(0);

  const dismissToast = useCallback((id: number) => {
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const notify = useCallback(
    (kind: ToastKind, message: string) => {
      const id = ++toastCounter.current;
      setToasts((current) => [...current, { id, kind, message }]);
      window.setTimeout(() => dismissToast(id), 6500);
    },
    [dismissToast],
  );

  const refreshSummary = useCallback(async () => {
    if (!session) return;
    const { client, me } = session;
    const canAccessAudit = me.role === "admin" || me.role === "auditor";
    const [approvalsResult, callsResult, auditResult, verifyResult] = await Promise.allSettled([
      client.listApprovals({ status: "pending", limit: 1 }),
      client.listCalls({ limit: 1 }),
      canAccessAudit ? client.searchAudit({ limit: 1 }) : Promise.reject(new Error("restricted")),
      canAccessAudit ? client.verifyAudit() : Promise.reject(new Error("restricted")),
    ]);
    setSummary({
      pending: approvalsResult.status === "fulfilled" ? approvalsResult.value.total : null,
      calls: callsResult.status === "fulfilled" ? callsResult.value.total : null,
      auditTotal: auditResult.status === "fulfilled" ? auditResult.value.total : null,
      chain: !canAccessAudit
        ? "restricted"
        : verifyResult.status === "fulfilled"
          ? verifyResult.value.valid
            ? "valid"
            : "invalid"
          : "unknown",
    });
  }, [session]);

  useEffect(() => {
    if (session) void refreshSummary();
  }, [session, refreshSummary]);

  const handleAuthenticated = useCallback((client: ApiClient, me: Principal) => {
    setSession({ client, me });
    setSummary(EMPTY_SUMMARY);
    setTab(me.role === "auditor" ? "audit" : "approvals");
    setRefreshTick((tick) => tick + 1);
  }, []);

  const handleChanged = useCallback(() => {
    void refreshSummary();
  }, [refreshSummary]);

  const handleRefresh = useCallback(() => {
    setRefreshTick((tick) => tick + 1);
    void refreshSummary();
  }, [refreshSummary]);

  const signOut = useCallback(() => {
    sessionStorage.removeItem("af_token");
    setSession(null);
    setSummary(EMPTY_SUMMARY);
    setToasts([]);
    setTab("approvals");
  }, []);

  if (!session) {
    return <Login onAuthenticated={handleAuthenticated} />;
  }

  const { client, me } = session;
  const meta = TAB_META[tab];
  const chainValue =
    summary.chain === "valid"
      ? "Valid"
      : summary.chain === "invalid"
        ? "Broken"
        : summary.chain === "restricted"
          ? "Restricted"
          : "—";
  const chainClass =
    summary.chain === "valid"
      ? "cell-ok"
      : summary.chain === "invalid"
        ? "cell-bad"
        : "cell-muted";

  const navButtons = TABS.map((value) => {
    const count = tabCount(value, summary);
    return (
      <button
        key={value}
        type="button"
        className={`nav-btn${tab === value ? " active" : ""}`}
        aria-current={tab === value ? "page" : undefined}
        onClick={() => setTab(value)}
      >
        <span className="nav-icon">
          <TabIcon tab={value} />
        </span>
        <span className="nav-label">{TAB_META[value].title}</span>
        {count !== null ? <span className="nav-count">{count}</span> : null}
      </button>
    );
  });

  return (
    <div className="app">
      <aside className="sidebar" aria-label="Console navigation">
        <div className="sidebar-brand">
          <div className="brand-mark">
            <ShieldMark size={26} />
          </div>
          <div>
            <div className="brand-name">Agent Firewall</div>
            <div className="brand-sub">Approval console</div>
          </div>
        </div>

        <div className="workspace">
          <div className="workspace-label">Tenant</div>
          <div className="workspace-value mono">{me.tenant_id}</div>
        </div>

        <nav className="nav" aria-label="Console sections">
          {navButtons}
        </nav>

        <div className="sidebar-spacer" />

        <div className="principal">
          <div className="principal-label">Signed in</div>
          <div className="principal-name">{me.name}</div>
          <div className="principal-meta">
            <span className="role-tag">{humanize(me.role)}</span>
            <span className="principal-id mono">{me.id}</span>
          </div>
        </div>
        <button className="btn btn-ghost sidebar-signout" type="button" onClick={signOut}>
          <IconSignOut />
          Sign out
        </button>
        <div className="sidebar-foot">Agent Firewall v0.1</div>
      </aside>

      <div className="main">
        <header className="topbar">
          <div className="mobile-brand">
            <div className="brand-mark brand-mark-small">
              <ShieldMark size={22} />
            </div>
            <div>
              <div className="brand-name">Agent Firewall</div>
              <div className="brand-sub">Approval console</div>
            </div>
          </div>

          <div className="page-head">
            <h1 className="page-title">{meta.title}</h1>
            <p className="page-sub">{meta.subtitle}</p>
          </div>

          <div className="top-actions">
            <span className="role-tag top-role">{humanize(me.role)}</span>
            <button className="btn btn-ghost btn-sm" type="button" onClick={handleRefresh}>
              <IconRefresh />
              Refresh
            </button>
          </div>
        </header>

        <nav className="mobile-nav" aria-label="Console sections">
          {navButtons}
          <button className="nav-btn mobile-signout" type="button" onClick={signOut}>
            <span className="nav-icon">
              <IconSignOut />
            </span>
            <span className="nav-label">Sign out</span>
          </button>
        </nav>

        <main className="container">
          <section className="status-rail" aria-label="Tenant overview">
            <div className={`status-cell${summary.pending ? " cell-warn" : ""}`}>
              <span className="status-k">Pending approvals</span>
              <span className="status-v">{summary.pending ?? "—"}</span>
            </div>
            <div className="status-cell">
              <span className="status-k">Tool calls</span>
              <span className="status-v">{summary.calls ?? "—"}</span>
            </div>
            <div className="status-cell">
              <span className="status-k">Audit events</span>
              <span className="status-v">{summary.auditTotal ?? "—"}</span>
            </div>
            <div className={`status-cell cell-chain ${chainClass}`}>
              <span className="status-k">Chain integrity</span>
              <span className="status-v">{chainValue}</span>
            </div>
          </section>

          <div className="tab-panel">
            {tab === "approvals" ? (
              <ApprovalsPanel
                key={`approvals-${refreshTick}`}
                client={client}
                me={me}
                onChanged={handleChanged}
                notify={notify}
              />
            ) : null}
            {tab === "calls" ? <CallsPanel key={`calls-${refreshTick}`} client={client} /> : null}
            {tab === "audit" ? (
              <AuditPanel
                key={`audit-${refreshTick}`}
                client={client}
                me={me}
                onChanged={handleChanged}
                notify={notify}
              />
            ) : null}
          </div>

          <footer className="app-foot">
            <span>Decisions are enforced server-side. This console never receives tool credentials.</span>
            <span className="mono">Agent Firewall v0.1 / {me.tenant_id}</span>
          </footer>
        </main>
      </div>

      <div className="toasts" aria-live="polite">
        {toasts.map((toast) => (
          <div key={toast.id} className={`toast toast-${toast.kind}`}>
            <span>{toast.message}</span>
            <button
              type="button"
              onClick={() => dismissToast(toast.id)}
              aria-label="Dismiss notification"
            >
              ×
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
