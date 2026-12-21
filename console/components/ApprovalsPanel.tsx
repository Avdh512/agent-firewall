"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiClient, describeError } from "../lib/client";
import {
  formatDateTime,
  humanize,
  relativeTime,
  shortHash,
  statusTone,
  truncate,
} from "../lib/format";
import type { ApprovalView, Principal, ToolCall } from "../lib/types";
import {
  Badge,
  EmptyState,
  ErrorBanner,
  InfoBanner,
  JsonBlock,
  LoadingLine,
  MetaItem,
} from "./ui";

const FILTERS = ["pending", "approved", "rejected", "expired", "all"] as const;
type Filter = (typeof FILTERS)[number];

export default function ApprovalsPanel({
  client,
  me,
  onChanged,
  notify,
}: {
  client: ApiClient;
  me: Principal;
  onChanged: () => void;
  notify: (kind: "success" | "error" | "info", message: string) => void;
}) {
  const [filter, setFilter] = useState<Filter>("pending");
  const [items, setItems] = useState<ApprovalView[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [comment, setComment] = useState("");
  const [deciding, setDeciding] = useState<"approve" | "reject" | null>(null);
  const [decisionError, setDecisionError] = useState<string | null>(null);
  const [callDetail, setCallDetail] = useState<ToolCall | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const selected = useMemo(
    () => items.find((item) => item.approval_id === selectedId) ?? null,
    [items, selectedId],
  );

  const load = useCallback(
    async (nextFilter: Filter) => {
      setLoading(true);
      setError(null);
      try {
        const result = await client.listApprovals({ status: nextFilter, limit: 100 });
        setItems(result.items);
        setTotal(result.total);
        setSelectedId((current) => {
          if (current && result.items.some((item) => item.approval_id === current)) return current;
          return result.items[0]?.approval_id ?? null;
        });
      } catch (err) {
        setError(describeError(err));
        setItems([]);
        setTotal(0);
      } finally {
        setLoading(false);
      }
    },
    [client],
  );

  useEffect(() => {
    void load(filter);
  }, [filter, load]);

  useEffect(() => {
    if (!selected) {
      setCallDetail(null);
      setDetailError(null);
      setDetailLoading(false);
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    setDetailError(null);
    client
      .getCall(selected.request_id)
      .then((call) => {
        if (!cancelled) setCallDetail(call);
      })
      .catch((err) => {
        if (!cancelled) {
          setCallDetail(null);
          setDetailError(describeError(err));
        }
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [client, selected]);

  async function decide(verdict: "approve" | "reject") {
    if (!selected) return;
    setDeciding(verdict);
    setDecisionError(null);
    try {
      const result = await client.decideApproval(selected.approval_id, verdict, comment);
      const message =
        verdict === "approve"
          ? `Approved ${selected.request_id}. Call status: ${result.status}.`
          : `Rejected ${selected.request_id}. The tool was not called.`;
      notify(result.status === "denied" || verdict === "reject" ? "info" : "success", message);
      setComment("");
      onChanged();
      await load(filter);
    } catch (err) {
      setDecisionError(describeError(err));
    } finally {
      setDeciding(null);
    }
  }

  const roleAllowed = selected ? selected.required_roles.includes(me.role) : false;
  const isSelf =
    selected !== null && (me.id === selected.user_id || me.id === selected.agent_id);
  const canDecide = Boolean(selected && selected.status === "pending" && selected.allowed);
  const cannotReason = !selected
    ? ""
    : selected.status !== "pending"
      ? `This approval is already ${selected.status}.`
      : !roleAllowed
        ? `Your role (${me.role}) cannot decide this call. Required role: ${selected.required_roles.join(", ") || "none configured"}.`
        : isSelf
          ? "Separation of duties: the requesting agent or end user cannot approve this call."
          : "Your principal cannot decide this call.";

  const effectiveArgs =
    callDetail?.effective_args ??
    callDetail?.effective_args_preview ??
    selected?.effective_args_preview ??
    selected?.args_preview ??
    null;
  const effectiveArgsHint = callDetail?.effective_args
    ? "decrypted for your role"
    : "redacted preview";
  const rawArgs = callDetail?.args ?? null;
  const argsDiffer =
    rawArgs !== null &&
    selected !== null &&
    callDetail?.args_hash !== callDetail?.effective_args_hash;

  return (
    <section>
      <div className="panel-head">
        <div>
          <h2 className="panel-title">Queue</h2>
          <p className="panel-sub">
            Held calls pause in the workflow. Sign-off binds to the effective argument hash and
            is rechecked against current policy before anything executes.
          </p>
        </div>
        <button className="btn btn-ghost btn-sm" type="button" onClick={() => void load(filter)} disabled={loading}>
          Refresh
        </button>
      </div>

      <div className="queue-toolbar">
        <div className="seg" role="tablist" aria-label="Approval status filter">
          {FILTERS.map((value) => (
            <button
              key={value}
              type="button"
              role="tab"
              aria-selected={filter === value}
              className={`seg-btn${filter === value ? " active" : ""}`}
              onClick={() => {
                setFilter(value);
                setComment("");
                setDecisionError(null);
              }}
            >
              {humanize(value)}
            </button>
          ))}
        </div>
        <span className="count-note">
          {total} {filter === "all" ? "total" : filter} · showing {items.length}
        </span>
      </div>

      <ErrorBanner message={error} />

      <div className="split">
        <div className="pane list-pane">
          {loading && items.length === 0 ? (
            <LoadingLine label="Loading approvals..." />
          ) : items.length === 0 ? (
            <EmptyState
              title={filter === "pending" ? "Queue is clear" : `No ${filter} approvals`}
              body={
                filter === "pending"
                  ? "When a call matches a rule that requires approval and pauses, it will appear here."
                  : "Try another status filter or refresh the queue."
              }
            />
          ) : (
            <div className="queue-list">
              {items.map((item) => {
                const active = item.approval_id === selectedId;
                return (
                  <button
                    key={item.approval_id}
                    type="button"
                    className={`queue-card${active ? " active" : ""}`}
                    onClick={() => {
                      setSelectedId(item.approval_id);
                      setComment("");
                      setDecisionError(null);
                    }}
                  >
                    <div className="queue-top">
                      <span className="mono queue-tool">{item.tool ?? "tool call"}</span>
                      <Badge tone={statusTone(item.status)} dot>
                        {humanize(item.status)}
                      </Badge>
                    </div>
                    <div className="queue-reason">{truncate(item.reason, 120)}</div>
                    <div className="queue-meta">
                      <span className="mono">{item.agent_id ?? "unknown agent"}</span>
                      <span>{relativeTime(item.expires_at)}</span>
                    </div>
                    <div className="queue-foot">
                      <span>needs {item.required_roles.join(" or ") || "—"}</span>
                      <span className="mono">{shortHash(item.args_hash, 12)}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="pane detail-pane">
          {!selected ? (
            <EmptyState
              title="Nothing selected"
              body="Pick a held call to inspect why it was paused, what arguments will be used, and who is allowed to decide."
            />
          ) : (
            <div className="detail">
              <div className="detail-head">
                <div>
                  <h3 className="detail-title mono">{selected.tool ?? "tool call"}</h3>
                  <div className="detail-id mono">{selected.request_id}</div>
                </div>
                <Badge tone={statusTone(selected.status)} dot>
                  {humanize(selected.status)}
                </Badge>
              </div>

              <div className="reason-box">
                <div className="reason-label">Why it was held</div>
                <div className="reason-text">{selected.reason}</div>
              </div>

              <div className="meta-grid">
                <MetaItem label="Approval ID">
                  <span className="mono">{selected.approval_id}</span>
                </MetaItem>
                <MetaItem label="Rule">
                  <span className="mono">{selected.rule_id ?? "—"}</span>
                </MetaItem>
                <MetaItem label="Policy version">{selected.policy_version ?? "—"}</MetaItem>
                <MetaItem label="Required role">
                  {selected.required_roles.join(", ") || "—"}
                </MetaItem>
                <MetaItem label="Agent">
                  <span className="mono">{selected.agent_id ?? "—"}</span>
                </MetaItem>
                <MetaItem label="End user">
                  <span className="mono">{selected.user_id ?? "—"}</span>
                </MetaItem>
                <MetaItem label="Expires">
                  {relativeTime(selected.expires_at)}
                  <span className="meta-dim"> · {formatDateTime(selected.expires_at)}</span>
                </MetaItem>
                <MetaItem label="Argument hash">
                  <span className="mono" title={selected.args_hash}>
                    {shortHash(selected.args_hash, 20)}
                  </span>
                </MetaItem>
              </div>

              <div className="chips">
                <Badge tone={roleAllowed ? "ok" : "muted"}>
                  {roleAllowed ? `Your role can decide (${me.role})` : `Needs ${selected.required_roles.join(" / ") || "role"}`}
                </Badge>
                {selected.allowed && selected.status === "pending" ? (
                  <Badge tone="ok">Allowed for you</Badge>
                ) : null}
                {isSelf ? <Badge tone="bad">Separation of duties</Badge> : null}
              </div>

              {detailLoading ? (
                <LoadingLine label="Loading call details..." />
              ) : (
                <>
                  <ErrorBanner message={detailError} />
                  <JsonBlock
                    label={callDetail?.effective_args ? "Effective arguments" : "Arguments preview"}
                    hint={effectiveArgsHint}
                    value={effectiveArgs}
                  />
                  {argsDiffer && rawArgs ? (
                    <JsonBlock
                      label="Arguments as submitted"
                      hint="before modify rules - the approver signs off on the effective arguments"
                      value={rawArgs}
                    />
                  ) : null}
                </>
              )}

              {callDetail?.matched_rules && callDetail.matched_rules.length > 0 ? (
                <div className="rule-list">
                  <div className="section-label">Matched rules</div>
                  {callDetail.matched_rules.map((rule) => (
                    <div className="rule-row" key={rule.rule_id}>
                      <span className="mono rule-id">{rule.rule_id}</span>
                      <Badge tone={statusTone(rule.effect)}>{rule.effect}</Badge>
                      <span className="rule-reason">{rule.reason}</span>
                    </div>
                  ))}
                </div>
              ) : null}

              {callDetail?.risk ? (
                <JsonBlock
                  label="Risk judge"
                  hint={callDetail.risk.unavailable ? "unavailable - failed closed" : callDetail.risk.model}
                  value={callDetail.risk}
                />
              ) : null}

              {selected.status !== "pending" ? (
                <InfoBanner tone={selected.status === "approved" ? "success" : "info"}>
                  <strong>{humanize(selected.status)}</strong>
                  {selected.verdict ? ` (${selected.verdict})` : ""}
                  {selected.approver_id ? ` by ${selected.approver_id}` : ""}
                  {selected.comment ? ` / Comment: “${selected.comment}”` : ""}
                  {selected.decided_at ? ` · ${formatDateTime(selected.decided_at)}` : ""}
                </InfoBanner>
              ) : canDecide ? (
                <div className="decision-box">
                  <label className="field">
                    <span className="field-label">Comment for the audit log</span>
                    <textarea
                      className="textarea"
                      rows={3}
                      value={comment}
                      onChange={(event) => setComment(event.target.value)}
                      placeholder="Why is this action OK (or not)? Optional, but useful to auditors."
                      maxLength={1000}
                      disabled={deciding !== null}
                    />
                  </label>
                  <ErrorBanner message={decisionError} />
                  <div className="decision-actions">
                    <button
                      className="btn btn-approve"
                      type="button"
                      onClick={() => void decide("approve")}
                      disabled={deciding !== null}
                    >
                      {deciding === "approve" ? "Approving..." : "Approve & run"}
                    </button>
                    <button
                      className="btn btn-reject"
                      type="button"
                      onClick={() => void decide("reject")}
                      disabled={deciding !== null}
                    >
                      {deciding === "reject" ? "Rejecting..." : "Reject"}
                    </button>
                  </div>
                  <p className="decision-note">
                    Approving re-runs the policy check and verifies the argument hash before the
                    tool executes. Rejecting never calls the tool.
                  </p>
                </div>
              ) : (
                <InfoBanner tone="warning">
                  {cannotReason}
                  {selected.status === "pending" ? " Ask an authorized operator to decide." : ""}
                </InfoBanner>
              )}

              {decisionError && !canDecide ? <ErrorBanner message={decisionError} /> : null}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
