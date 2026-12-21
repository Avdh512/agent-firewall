"use client";

import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { ApiClient, describeError } from "../lib/client";
import {
  formatDateTime,
  humanize,
  relativeTime,
  shortHash,
  statusTone,
  truncate,
} from "../lib/format";
import type { ToolCall, ToolCallSummary } from "../lib/types";
import {
  Badge,
  EmptyState,
  ErrorBanner,
  InfoBanner,
  JsonBlock,
  LoadingLine,
  MetaItem,
} from "./ui";

const PAGE_SIZE = 50;
const STATUS_OPTIONS = [
  "",
  "succeeded",
  "pending_approval",
  "denied",
  "rejected",
  "expired",
  "failed",
  "unknown",
  "processing",
  "executing",
];

type AppliedFilters = { status: string; tool: string; agent: string };

export default function CallsPanel({ client }: { client: ApiClient }) {
  const [statusFilter, setStatusFilter] = useState("");
  const [toolFilter, setToolFilter] = useState("");
  const [agentFilter, setAgentFilter] = useState("");
  const [applied, setApplied] = useState<AppliedFilters>({ status: "", tool: "", agent: "" });
  const [offset, setOffset] = useState(0);
  const [items, setItems] = useState<ToolCallSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ToolCall | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const selected = items.find((item) => item.request_id === selectedId) ?? null;

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await client.listCalls({
        status: applied.status || undefined,
        tool: applied.tool.trim() || undefined,
        agent_id: applied.agent.trim() || undefined,
        limit: PAGE_SIZE,
        offset,
      });
      setItems(result.items);
      setTotal(result.total);
      setSelectedId((current) => {
        if (current && result.items.some((item) => item.request_id === current)) return current;
        return result.items[0]?.request_id ?? null;
      });
    } catch (err) {
      setError(describeError(err));
      setItems([]);
      setTotal(0);
    } finally {
      setLoading(false);
    }
  }, [applied, client, offset]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      setDetailError(null);
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    setDetailError(null);
    client
      .getCall(selectedId)
      .then((call) => {
        if (!cancelled) setDetail(call);
      })
      .catch((err) => {
        if (!cancelled) {
          setDetail(null);
          setDetailError(describeError(err));
        }
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [client, selectedId]);

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setOffset(0);
    setApplied({ status: statusFilter, tool: toolFilter, agent: agentFilter });
  }

  function resetFilters() {
    setStatusFilter("");
    setToolFilter("");
    setAgentFilter("");
    setOffset(0);
    setApplied({ status: "", tool: "", agent: "" });
  }

  const showingFrom = total === 0 ? 0 : offset + 1;
  const showingTo = Math.min(offset + items.length, total);
  const detailStatus = detail?.status ?? selected?.status;
  const detailTool = selected?.tool ?? "tool call";

  return (
    <section>
      <div className="panel-head">
        <div>
          <h2 className="panel-title">Call history</h2>
          <p className="panel-sub">
            Decisions, matched rules, risk scores and outcomes. Sensitive arguments stay
            redacted for non-approver roles.
          </p>
        </div>
        <button className="btn btn-ghost btn-sm" type="button" onClick={() => void load()} disabled={loading}>
          Refresh
        </button>
      </div>

      <form className="filters" onSubmit={applyFilters}>
        <label className="field field-compact">
          <span className="field-label">Status</span>
          <select
            className="select"
            value={statusFilter}
            onChange={(event) => setStatusFilter(event.target.value)}
          >
            {STATUS_OPTIONS.map((value) => (
              <option key={value} value={value}>
                {value ? humanize(value) : "All statuses"}
              </option>
            ))}
          </select>
        </label>
        <label className="field field-compact">
          <span className="field-label">Tool</span>
          <input
            className="input"
            value={toolFilter}
            onChange={(event) => setToolFilter(event.target.value)}
            placeholder="payments.refund"
            spellCheck={false}
          />
        </label>
        <label className="field field-compact">
          <span className="field-label">Agent ID</span>
          <input
            className="input"
            value={agentFilter}
            onChange={(event) => setAgentFilter(event.target.value)}
            placeholder="agt_support"
            spellCheck={false}
          />
        </label>
        <div className="filter-actions">
          <button className="btn btn-primary btn-sm" type="submit" disabled={loading}>
            Apply
          </button>
          <button className="btn btn-ghost btn-sm" type="button" onClick={resetFilters} disabled={loading}>
            Clear
          </button>
        </div>
      </form>

      <ErrorBanner message={error} />

      <div className="split">
        <div className="pane list-pane">
          {loading && items.length === 0 ? (
            <LoadingLine label="Loading tool calls..." />
          ) : items.length === 0 ? (
            <EmptyState
              title="No calls found"
              body="Submit a tool call with an agent key, or clear the filters to see the full history."
            />
          ) : (
            <>
              <div className="queue-list">
                {items.map((item) => {
                  const active = item.request_id === selectedId;
                  return (
                    <button
                      key={item.request_id}
                      type="button"
                      className={`queue-card${active ? " active" : ""}`}
                      onClick={() => setSelectedId(item.request_id)}
                    >
                      <div className="queue-top">
                        <span className="mono queue-tool">{item.tool}</span>
                        <Badge tone={statusTone(item.status)} dot>
                          {humanize(item.status)}
                        </Badge>
                      </div>
                      <div className="queue-reason">
                        {truncate(item.reason || item.error || "No reason recorded", 110)}
                      </div>
                      <div className="queue-meta">
                        <span className="mono">
                          {item.request_id} · {item.agent_id}
                        </span>
                        <span>{relativeTime(item.created_at)}</span>
                      </div>
                      <div className="queue-foot">
                        <span>
                          {item.decision ? `decision: ${item.decision}` : "no decision recorded"}
                        </span>
                        <span className="mono">{shortHash(item.request_id.replace("req_", ""), 8)}</span>
                      </div>
                    </button>
                  );
                })}
              </div>
              <div className="pager">
                <span className="count-note">
                  Showing {showingFrom}–{showingTo} of {total}
                </span>
                <div className="pager-actions">
                  <button
                    className="btn btn-ghost btn-sm"
                    type="button"
                    onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                    disabled={offset === 0 || loading}
                  >
                    Previous
                  </button>
                  <button
                    className="btn btn-ghost btn-sm"
                    type="button"
                    onClick={() => setOffset(offset + PAGE_SIZE)}
                    disabled={offset + PAGE_SIZE >= total || loading}
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </div>

        <div className="pane detail-pane">
          {!selected ? (
            <EmptyState
              title="Nothing selected"
              body="Choose a call to inspect the full decision trail, argument previews, and execution result."
            />
          ) : (
            <div className="detail">
              <div className="detail-head">
                <div>
                  <h3 className="detail-title mono">{detailTool}</h3>
                  <div className="detail-id mono">{selected.request_id}</div>
                </div>
                <Badge tone={statusTone(detailStatus)} dot>
                  {humanize(detailStatus)}
                </Badge>
              </div>

              <div className="reason-box">
                <div className="reason-label">Decision reason</div>
                <div className="reason-text">
                  {detail?.reason || selected.reason || selected.error || "No reason recorded."}
                </div>
              </div>

              <div className="meta-grid">
                <MetaItem label="Decision">{detail?.decision ?? selected.decision ?? "—"}</MetaItem>
                <MetaItem label="Rule">
                  <span className="mono">{detail?.rule_id ?? selected.rule_id ?? "—"}</span>
                </MetaItem>
                <MetaItem label="Policy version">
                  {detail?.policy_version ?? selected.policy_version ?? "—"}
                </MetaItem>
                <MetaItem label="Approval ID">
                  <span className="mono">{detail?.approval_id ?? selected.approval_id ?? "—"}</span>
                </MetaItem>
                <MetaItem label="Agent">
                  <span className="mono">{selected.agent_id}</span>
                </MetaItem>
                <MetaItem label="End user">
                  <span className="mono">{selected.user_id ?? "—"}</span>
                </MetaItem>
                <MetaItem label="Created">{formatDateTime(detail?.created_at ?? selected.created_at)}</MetaItem>
                <MetaItem label="Updated">{formatDateTime(detail?.updated_at ?? selected.updated_at)}</MetaItem>
                <MetaItem label="Argument hash" wide>
                  <span className="mono" title={detail?.args_hash ?? selected.args_hash}>
                    {detail?.args_hash ?? selected.args_hash}
                  </span>
                </MetaItem>
                <MetaItem label="Effective argument hash" wide>
                  <span className="mono" title={detail?.effective_args_hash ?? selected.effective_args_hash ?? ""}>
                    {detail?.effective_args_hash ?? selected.effective_args_hash ?? "—"}
                  </span>
                </MetaItem>
              </div>

              {detail?.error ? <ErrorBanner message={detail.error} /> : null}

              {detailLoading ? <LoadingLine label="Loading call detail..." /> : null}
              <ErrorBanner message={detail?.error ? null : detailError} />

              {detail?.matched_rules && detail.matched_rules.length > 0 ? (
                <div className="rule-list">
                  <div className="section-label">Matched rules</div>
                  {detail.matched_rules.map((rule) => (
                    <div className="rule-row" key={rule.rule_id}>
                      <span className="mono rule-id">{rule.rule_id}</span>
                      <Badge tone={statusTone(rule.effect)}>{rule.effect}</Badge>
                      <span className="rule-reason">{rule.reason}</span>
                    </div>
                  ))}
                </div>
              ) : null}

              {detail?.args ? (
                <JsonBlock
                  label="Arguments as submitted"
                  hint="decrypted for your role"
                  value={detail.args}
                />
              ) : detail?.args_preview ? (
                <JsonBlock
                  label="Arguments preview"
                  hint="redacted"
                  value={detail.args_preview}
                />
              ) : selected.args_preview ? (
                <JsonBlock label="Arguments preview" hint="redacted" value={selected.args_preview} />
              ) : null}

              {detail?.effective_args ? (
                <JsonBlock
                  label="Effective arguments"
                  hint="what the tool received"
                  value={detail.effective_args}
                />
              ) : detail?.effective_args_preview &&
                JSON.stringify(detail.effective_args_preview) !== JSON.stringify(detail.args_preview) ? (
                <JsonBlock
                  label="Effective arguments preview"
                  hint="redacted"
                  value={detail.effective_args_preview}
                />
              ) : null}

              {detail?.risk ? (
                <JsonBlock
                  label="Risk judge"
                  hint={detail.risk.unavailable ? "unavailable - failed closed for writes" : detail.risk.model}
                  value={detail.risk}
                />
              ) : null}

              {detail?.recheck ? (
                <JsonBlock label="Recheck after approval" hint="policy + argument hash" value={detail.recheck} />
              ) : null}

              {detail?.result ? (
                <JsonBlock label="Result" value={detail.result} />
              ) : detail?.result_preview ? (
                <JsonBlock label="Result preview" hint="redacted" value={detail.result_preview} />
              ) : selected.result_preview ? (
                <JsonBlock label="Result preview" hint="redacted" value={selected.result_preview} />
              ) : null}

              {!detailLoading && detail && detail.matched_rules && detail.matched_rules.length === 0 ? (
                <InfoBanner tone="info">
                  No policy rule matched this call. The default-deny rule blocked it.
                </InfoBanner>
              ) : null}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
