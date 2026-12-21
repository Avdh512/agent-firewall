"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { ApiClient, describeError } from "../lib/client";
import {
  eventTone,
  formatDateTime,
  humanize,
  shortHash,
} from "../lib/format";
import type { AuditEvent, Principal, VerifyResponse } from "../lib/types";
import {
  Badge,
  EmptyState,
  ErrorBanner,
  InfoBanner,
  JsonBlock,
  LoadingLine,
} from "./ui";

const PAGE_SIZE = 100;
const EVENT_TYPES = [
  "",
  "call.received",
  "policy.decision",
  "approval.requested",
  "approval.approved",
  "approval.rejected",
  "approval.expired",
  "policy.recheck",
  "call.executed",
  "call.failed",
  "call.unknown",
  "call.denied",
  "policy.published",
];

type Order = "asc" | "desc";
type AppliedFilters = { callId: string; type: string; order: Order };

export default function AuditPanel({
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
  const canAccess = me.role === "admin" || me.role === "auditor";
  const [callId, setCallId] = useState("");
  const [type, setType] = useState("");
  const [order, setOrder] = useState<Order>("desc");
  const [applied, setApplied] = useState<AppliedFilters>({ callId: "", type: "", order: "desc" });
  const [offset, setOffset] = useState(0);
  const [items, setItems] = useState<AuditEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [verify, setVerify] = useState<VerifyResponse | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const autoVerified = useRef(false);

  const load = useCallback(async () => {
    if (!canAccess) {
      setLoading(false);
      setItems([]);
      setTotal(0);
      setError(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const result = await client.searchAudit({
        call_id: applied.callId.trim() || undefined,
        type: applied.type || undefined,
        order: applied.order,
        limit: PAGE_SIZE,
        offset,
      });
      setItems(result.items);
      setTotal(result.total);
    } catch (err) {
      setError(describeError(err));
      setItems([]);
      setTotal(0);
    } finally {
      setLoading(false);
    }
  }, [applied, canAccess, client, offset]);

  useEffect(() => {
    void load();
  }, [load]);

  const runVerify = useCallback(async () => {
    if (!canAccess) return;
    setVerifying(true);
    setVerifyError(null);
    try {
      const result = await client.verifyAudit();
      setVerify(result);
      onChanged();
      if (result.valid) {
        notify("success", `Hash chain valid across ${result.events} events.`);
      } else {
        notify("error", `Chain verification failed at event #${result.broken_at_seq ?? "?"}: ${result.reason ?? "unknown"}`);
      }
    } catch (err) {
      setVerifyError(describeError(err));
    } finally {
      setVerifying(false);
    }
  }, [canAccess, client, notify, onChanged]);

  useEffect(() => {
    if (canAccess && !autoVerified.current) {
      autoVerified.current = true;
      void runVerify();
    }
  }, [canAccess, runVerify]);

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setOffset(0);
    setApplied({ callId, type, order });
  }

  function resetFilters() {
    setCallId("");
    setType("");
    setOrder("desc");
    setOffset(0);
    setApplied({ callId: "", type: "", order: "desc" });
  }

  async function exportCsv() {
    if (!canAccess) return;
    setExporting(true);
    try {
      const { blob, filename } = await client.exportAuditCsv({
        call_id: applied.callId.trim() || undefined,
        type: applied.type || undefined,
        limit: 1000,
      });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      notify("success", `Exported audit events to ${filename}.`);
    } catch (err) {
      notify("error", describeError(err));
    } finally {
      setExporting(false);
    }
  }

  const showingFrom = total === 0 ? 0 : offset + 1;
  const showingTo = Math.min(offset + items.length, total);

  return (
    <section>
      <div className="panel-head">
        <div>
          <h2 className="panel-title">Event log</h2>
          <p className="panel-sub">
            Append-only, tenant-scoped and hash-chained. Search events, confirm the chain, or
            export the trail for an auditor.
          </p>
        </div>
        <div className="head-actions">
          <button
            className="btn btn-ghost btn-sm"
            type="button"
            onClick={() => void runVerify()}
            disabled={!canAccess || verifying}
            title={canAccess ? "Recompute the tenant hash chain" : "Requires auditor or admin role"}
          >
            {verifying ? "Verifying..." : "Verify chain"}
          </button>
          <button
            className="btn btn-primary btn-sm"
            type="button"
            onClick={() => void exportCsv()}
            disabled={!canAccess || exporting}
            title={canAccess ? "Download matching events as CSV" : "Requires auditor or admin role"}
          >
            {exporting ? "Exporting..." : "Export CSV"}
          </button>
        </div>
      </div>

      {!canAccess ? (
        <InfoBanner tone="warning">
          Audit events, chain verification and CSV export require the <code>auditor</code> or{" "}
          <code>admin</code> role. Switch to one of those keys to inspect the trail. Event views
          never include decrypted arguments.
        </InfoBanner>
      ) : null}

      <form className="filters" onSubmit={applyFilters} aria-disabled={!canAccess}>
        <label className="field field-compact field-grow">
          <span className="field-label">Call ID</span>
          <input
            className="input mono"
            value={callId}
            onChange={(event) => setCallId(event.target.value)}
            placeholder="req_..."
            spellCheck={false}
            disabled={!canAccess}
          />
        </label>
        <label className="field field-compact">
          <span className="field-label">Event type</span>
          <select
            className="select"
            value={type}
            onChange={(event) => setType(event.target.value)}
            disabled={!canAccess}
          >
            {EVENT_TYPES.map((value) => (
              <option key={value} value={value}>
                {value || "All events"}
              </option>
            ))}
          </select>
        </label>
        <label className="field field-compact">
          <span className="field-label">Order</span>
          <select
            className="select"
            value={order}
            onChange={(event) => setOrder(event.target.value as Order)}
            disabled={!canAccess}
          >
            <option value="desc">Newest first</option>
            <option value="asc">Oldest first</option>
          </select>
        </label>
        <div className="filter-actions">
          <button className="btn btn-primary btn-sm" type="submit" disabled={!canAccess || loading}>
            Search
          </button>
          <button
            className="btn btn-ghost btn-sm"
            type="button"
            onClick={resetFilters}
            disabled={!canAccess || loading}
          >
            Clear
          </button>
        </div>
      </form>

      {verify ? (
        <div className={`verify-box ${verify.valid ? "verify-valid" : "verify-invalid"}`}>
          <div className="verify-title">
            {verify.valid
              ? `Chain valid: ${verify.events} events verified`
              : `Chain broken at event #${verify.broken_at_seq ?? "?"}`}
          </div>
          <div className="verify-detail">
            {verify.valid ? (
              <>
                Head #{verify.head_seq ?? verify.events} ·{" "}
                <span className="mono" title={verify.head_hash ?? ""}>
                  {shortHash(verify.head_hash, 28)}
                </span>{" "}
                · {verify.events_checked} events recomputed
              </>
            ) : (
              <>{verify.reason ?? "The stored hash chain does not match its contents."}</>
            )}
          </div>
        </div>
      ) : null}
      <ErrorBanner message={verifyError} />
      <ErrorBanner message={error} />

      <div className="timeline">
        {!canAccess ? (
          <EmptyState
            title="Audit access restricted"
            body="Switch to an auditor or admin token from the sign-in screen to browse events, verify the chain and export CSV."
          />
        ) : loading && items.length === 0 ? (
          <LoadingLine label="Loading audit events..." />
        ) : items.length === 0 ? (
          <EmptyState
            title="No matching events"
            body="Once calls, approvals or policy publications happen, their events appear here in chain order."
          />
        ) : (
          items.map((event) => (
            <article className="event-card" key={event.id}>
              <div className="event-head">
                <div className="event-left">
                  <span className="event-seq">#{event.seq}</span>
                  <Badge tone={eventTone(event.type)} dot>
                    {event.type}
                  </Badge>
                  {event.call_id ? <span className="mono event-call">{event.call_id}</span> : null}
                </div>
                <span className="event-time">{formatDateTime(event.created_at)}</span>
              </div>
              <div className="event-hashes mono">
                <span title={event.hash}>hash {shortHash(event.hash, 16)}</span>
                <span className="hash-arrow">←</span>
                <span title={event.previous_hash}>prev {shortHash(event.previous_hash, 16)}</span>
              </div>
              <details className="event-payload">
                <summary>Payload</summary>
                <JsonBlock label="Event payload" value={event.payload} />
              </details>
            </article>
          ))
        )}
      </div>

      {canAccess ? (
        <div className="pager pager-wide">
          <span className="count-note">
            Showing {showingFrom}–{showingTo} of {total} events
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
      ) : null}
    </section>
  );
}
